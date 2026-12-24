//! Sessions on the provider's lanes: a command or a terminal joined to a
//! running workload, and a workload's own output — multiplexed by session
//! number on one lane per (owner, consumer), with per-session credit
//! (`host_process::session`).
//!
//! A command runs with a pipe for its standard input and one for its
//! merged output; a terminal on a pseudo-terminal. Each joins the workload
//! (its control group, every namespace of its init, its environment, cwd,
//! identity and confinement) as the workload's own processes are, forked
//! from the serve thread and bound to the provider. Output is read only
//! within the consumer's credit: a command or a terminal that outruns its
//! consumer blocks on its own output, never losing a byte. A workload's own
//! output is drained always, into its log ([`LogRing`]), which holds
//! `LOG_HOLD` bytes past the credit and drops the oldest beyond, counted.

use std::collections::VecDeque;
use std::ffi::CString;

use fluxor_abi::answer;
use fluxor_abi::platform::linux::host_process::session as s;
use fluxor_host_lane::open_set::Item;

use crate::child;
use crate::sandbox::HpSlot;

/// A lane record: `[kind:u8][len:u16][body]`.
pub fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(s::FRAME_HDR + body.len());
    f.push(kind);
    f.extend_from_slice(&(body.len() as u16).to_le_bytes());
    f.extend_from_slice(body);
    f
}

/// `REFUSED`: session `id` did not open, and why.
pub fn refused(id: u32, answer: i32) -> Vec<u8> {
    ended(s::REFUSED, id, answer)
}

/// `EXITED`: session `id` is over, with `code`.
pub fn exited(id: u32, code: i32) -> Vec<u8> {
    ended(s::EXITED, id, code)
}

fn ended(kind: u8, id: u32, how: i32) -> Vec<u8> {
    let mut b = id.to_le_bytes().to_vec();
    b.extend_from_slice(&how.to_le_bytes());
    frame(kind, &b)
}

/// Session `id`, not open yet, as item `number` of its lane's open set: the
/// workload it asks for ends with this provider.
pub fn asked(number: u64, id: u32) -> Item {
    Item::new(number, &refused(id, answer::NO_SUBJECT), &[])
}

/// Session `id`, open, as item `number` of its lane's open set: what it runs
/// is killed with this provider.
pub fn open(number: u64, id: u32) -> Item {
    Item::new(number, &exited(id, 128 + libc::SIGKILL), &[])
}

/// `(kind, body)` of a lane record, `None` for one whose length does not
/// account for its bytes.
pub fn unframe(rec: &[u8]) -> Option<(u8, &[u8])> {
    let (&kind, rest) = rec.split_first()?;
    let len = u16::from_le_bytes([*rest.first()?, *rest.get(1)?]) as usize;
    let body = rest.get(2..)?;
    (body.len() == len).then_some((kind, body))
}

/// A workload's own output, drained from its pipe whatever its consumers
/// do: at most `LOG_HOLD` bytes held, the oldest dropped past it.
#[derive(Default)]
pub struct LogRing {
    buf: VecDeque<u8>,
    /// Bytes dropped since a consumer was last told.
    pub dropped: u64,
    /// The pipe reached its end: the workload and everything holding its
    /// output are gone.
    pub ended: bool,
}

impl LogRing {
    /// Read what `fd` (non-blocking) holds now. `true` when anything came.
    pub fn drain(&mut self, fd: i32) -> bool {
        if self.ended || fd < 0 {
            return false;
        }
        let mut any = false;
        let mut chunk = [0u8; 4096];
        loop {
            // SAFETY: `chunk` is writable for its length; `fd` the slot's.
            let n = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
            if n > 0 {
                any = true;
                self.buf.extend(&chunk[..n as usize]);
                let over = self.buf.len().saturating_sub(s::LOG_HOLD);
                if over > 0 {
                    self.buf.drain(..over);
                    self.dropped += over as u64;
                }
                continue;
            }
            if n == 0 {
                self.ended = true;
                return true;
            }
            return any;
        }
    }

    /// Take up to `max` bytes, oldest first.
    pub fn take(&mut self, max: usize) -> Vec<u8> {
        let n = max.min(self.buf.len());
        self.buf.drain(..n).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

/// What a session reads and runs.
enum Kind {
    /// A command: its pid (an intermediate inside an isolated workload),
    /// its input's write end (-1 once at its end) and its output's read end.
    Exec { pid: i32, stdin_w: i32, out_r: i32 },
    /// A terminal: its pid and the pseudo-terminal's master.
    Tty { pid: i32, master: i32 },
    /// The workload's own output, from its log.
    Log,
}

/// What an `OPEN` asks for.
pub struct Open<'a> {
    pub kind: u8,
    pub rows: u16,
    pub cols: u16,
    pub cmd: &'a [u8],
}

/// One session.
pub struct Session {
    pub lane: u8,
    pub id: u32,
    /// The item of its lane's open set it is.
    pub item: u64,
    /// The workload's slot, and the generation it had when the session
    /// opened.
    pub workload: usize,
    pub generation: u32,
    kind: Kind,
    credit: u64,
    /// Read, not yet on the lane.
    out: Vec<u8>,
    /// Input not yet written.
    input: Vec<u8>,
    eof_owed: bool,
    /// The process's exit code once reaped.
    exited: Option<i32>,
    /// Its output reached its end.
    out_ended: bool,
    /// `EXITED` was sent: the session is over.
    pub done: bool,
}

/// The command line `cmd` (UTF-8, whitespace-split, NUL-bounded) as argv.
fn argv_of(cmd: &[u8]) -> Result<Vec<CString>, i32> {
    let end = cmd.iter().position(|&b| b == 0).unwrap_or(cmd.len());
    let line = core::str::from_utf8(&cmd[..end])
        .map_err(|_| answer::INVALID)?
        .trim();
    if line.is_empty() {
        return Err(answer::INVALID);
    }
    line.split_whitespace()
        .map(|t| CString::new(t).map_err(|_| answer::INVALID))
        .collect()
}

fn set_nonblock(fd: i32) {
    // SAFETY: integer arguments on a descriptor the caller owns.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
    }
}

impl Session {
    /// Open the session `what` asks for on lane `lane` as `id`, item `item`
    /// of the lane's open set, joined to `slot` (a log session is not). The
    /// refusals `session::REFUSED` states.
    pub fn open(
        lane: u8,
        id: u32,
        item: u64,
        workload: usize,
        generation: u32,
        slot: &HpSlot,
        what: &Open<'_>,
    ) -> Result<Session, i32> {
        let kind = match what.kind {
            s::LOG => Kind::Log,
            s::EXEC => spawn_exec(slot, what.cmd)?,
            s::TTY => spawn_tty(slot, what.cmd, what.rows, what.cols)?,
            _ => return Err(answer::INVALID),
        };
        Ok(Session {
            lane,
            id,
            item,
            workload,
            generation,
            kind,
            credit: u64::from(s::INITIAL_CREDIT),
            out: Vec::new(),
            input: Vec::new(),
            eof_owed: false,
            exited: None,
            out_ended: false,
            done: false,
        })
    }

    pub fn is_log(&self) -> bool {
        matches!(self.kind, Kind::Log)
    }

    /// The descriptors whose readiness is this session's work.
    pub fn fds(&self) -> Vec<i32> {
        match self.kind {
            Kind::Exec { out_r, .. } => vec![out_r],
            Kind::Tty { master, .. } => vec![master],
            Kind::Log => Vec::new(),
        }
    }

    pub fn credit(&mut self, n: u32) {
        self.credit = self.credit.saturating_add(u64::from(n));
    }

    pub fn input(&mut self, bytes: &[u8]) {
        self.input.extend_from_slice(bytes);
    }

    pub fn eof(&mut self) {
        self.eof_owed = true;
    }

    /// A terminal's window.
    pub fn resize(&self, rows: u16, cols: u16) {
        if let Kind::Tty { master, .. } = self.kind {
            let ws = libc::winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // SAFETY: the session's master; `ws` live for the call.
            unsafe { libc::ioctl(master, libc::TIOCSWINSZ, &ws) };
        }
    }

    /// The host signal `sig` to the session's process group.
    pub fn signal(&self, sig: i32) {
        let pid = match self.kind {
            Kind::Exec { pid, .. } | Kind::Tty { pid, .. } => pid,
            Kind::Log => return,
        };
        if self.exited.is_none() {
            // SAFETY: an unreaped child of this process (its own group).
            unsafe {
                if libc::kill(-pid, sig) != 0 {
                    libc::kill(pid, sig);
                }
            }
        }
    }

    /// Write owed input; reap; read output within the credit (a log
    /// session's from `log`); hand what is read to `send` (a lane record,
    /// and how the session stands once it is told, where that changes),
    /// which answers `false` when the lane is full. `true` when anything
    /// moved.
    pub fn pump(
        &mut self,
        log: Option<&mut LogRing>,
        workload_exit: Option<i32>,
        send: &mut dyn FnMut(&[u8], Option<&Item>) -> bool,
    ) -> bool {
        if self.done {
            return false;
        }
        let mut moved = self.write_input();
        self.reap();
        match self.kind {
            Kind::Log => {
                if let Some(log) = log {
                    if log.dropped > 0 && self.out.is_empty() {
                        let mut b = self.id.to_le_bytes().to_vec();
                        b.extend_from_slice(&log.dropped.to_le_bytes());
                        if send(&frame(s::DROPPED, &b), None) {
                            log.dropped = 0;
                            moved = true;
                        }
                    }
                    if self.out.is_empty() && self.credit > 0 {
                        let want = (self.credit as usize).min(s::OUTPUT_MAX);
                        self.out = log.take(want);
                    }
                    self.out_ended = log.ended && log.is_empty();
                    self.exited = workload_exit.filter(|_| self.out_ended);
                }
            }
            Kind::Exec { out_r: fd, .. } | Kind::Tty { master: fd, .. } => {
                if self.out.is_empty() && self.credit > 0 && !self.out_ended {
                    let want = (self.credit as usize).min(s::OUTPUT_MAX);
                    let mut buf = vec![0u8; want];
                    // SAFETY: `buf` writable for its length; the session's fd.
                    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), want) };
                    if n > 0 {
                        buf.truncate(n as usize);
                        self.out = buf;
                    } else if n == 0 {
                        self.out_ended = true;
                    } else {
                        let e = fluxor_host_lane::answer::last_host_errno();
                        // A terminal's master reads EIO once every slave is
                        // closed: the end of its output.
                        if e == libc::EIO {
                            self.out_ended = true;
                        }
                    }
                } else if self.out.is_empty() && !self.out_ended && self.exited.is_some() {
                    // Out of credit after its process ended: its output is
                    // over once nothing is left to read and nothing holds
                    // it open.
                    self.out_ended = drained_and_hung_up(fd);
                }
            }
        }
        if !self.out.is_empty() {
            let mut b = self.id.to_le_bytes().to_vec();
            b.extend_from_slice(&self.out);
            if send(&frame(s::OUTPUT, &b), None) {
                self.credit = self.credit.saturating_sub(self.out.len() as u64);
                self.out.clear();
                moved = true;
            }
        }
        if self.out.is_empty() && self.out_ended {
            if let Some(code) = self.exited {
                if send(&exited(self.id, code), Some(&Item::gone(self.item))) {
                    self.done = true;
                    self.close_fds();
                    moved = true;
                }
            }
        }
        moved
    }

    fn write_input(&mut self) -> bool {
        let fd = match self.kind {
            Kind::Exec { stdin_w, .. } => stdin_w,
            Kind::Tty { master, .. } => master,
            Kind::Log => return false,
        };
        let mut moved = false;
        if fd >= 0 && !self.input.is_empty() {
            // SAFETY: the session's descriptor; `input` live for the call.
            let n = unsafe { libc::write(fd, self.input.as_ptr().cast(), self.input.len()) };
            if n > 0 {
                self.input.drain(..n as usize);
                moved = true;
            }
        }
        if self.eof_owed && self.input.is_empty() {
            self.eof_owed = false;
            match &mut self.kind {
                Kind::Exec { stdin_w, .. } if *stdin_w >= 0 => {
                    // SAFETY: the session's own write end, closed once.
                    unsafe { libc::close(*stdin_w) };
                    *stdin_w = -1;
                }
                Kind::Tty { master, .. } => {
                    // The terminal's end-of-file character.
                    // SAFETY: the session's master.
                    unsafe { libc::write(*master, [4u8].as_ptr().cast(), 1) };
                }
                _ => {}
            }
            moved = true;
        }
        moved
    }

    fn reap(&mut self) {
        if self.exited.is_some() {
            return;
        }
        let pid = match self.kind {
            Kind::Exec { pid, .. } | Kind::Tty { pid, .. } => pid,
            Kind::Log => return,
        };
        let mut st: libc::c_int = 0;
        // SAFETY: our own child.
        if unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) } == pid {
            self.exited = Some(code_of(st));
        }
    }

    /// End the session: its process killed and reaped, its descriptors
    /// closed. The exit code, for `EXITED`.
    pub fn close(&mut self) -> i32 {
        self.reap();
        if self.exited.is_none() {
            match self.kind {
                Kind::Exec { pid, .. } | Kind::Tty { pid, .. } => {
                    // SAFETY: an unreaped child of this process.
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                        libc::kill(pid, libc::SIGKILL);
                        let mut st: libc::c_int = 0;
                        while libc::waitpid(pid, &mut st, 0) < 0
                            && fluxor_host_lane::answer::last_host_errno() == libc::EINTR
                        {
                        }
                        self.exited = Some(code_of(st));
                    }
                }
                Kind::Log => self.exited = Some(0),
            }
        }
        self.close_fds();
        self.done = true;
        self.exited.unwrap_or(0)
    }

    fn close_fds(&mut self) {
        match &mut self.kind {
            Kind::Exec { stdin_w, out_r, .. } => {
                for fd in [stdin_w, out_r] {
                    if *fd >= 0 {
                        // SAFETY: the session's own descriptor, closed once.
                        unsafe { libc::close(*fd) };
                        *fd = -1;
                    }
                }
            }
            Kind::Tty { master, .. } => {
                if *master >= 0 {
                    // SAFETY: as above.
                    unsafe { libc::close(*master) };
                    *master = -1;
                }
            }
            Kind::Log => {}
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if !self.done {
            self.close();
        }
    }
}

/// Whether `fd` (a pipe's read end, a terminal's master) holds nothing more
/// and its every writer is gone.
fn drained_and_hung_up(fd: i32) -> bool {
    let mut left: libc::c_int = 0;
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: the session's descriptor; `left` and `p` live for the calls.
    unsafe {
        libc::poll(&mut p, 1, 0);
        libc::ioctl(fd, libc::FIONREAD, &mut left) == 0
            && left == 0
            && p.revents & (libc::POLLHUP | libc::POLLERR) != 0
    }
}

/// A wait status as an exit code: the code, or `128 + signal`.
fn code_of(st: libc::c_int) -> i32 {
    if libc::WIFEXITED(st) {
        libc::WEXITSTATUS(st)
    } else if libc::WIFSIGNALED(st) {
        128 + libc::WTERMSIG(st)
    } else {
        126
    }
}

/// A command joined to the workload `slot`: its input a pipe, its merged
/// output another.
fn spawn_exec(slot: &HpSlot, cmd: &[u8]) -> Result<Kind, i32> {
    let args = argv_of(cmd)?;
    let mut argv: Vec<*const libc::c_char> = args.iter().map(|c| c.as_ptr()).collect();
    argv.push(core::ptr::null());
    let join = slot.join()?;
    let proc = &slot.proc;
    let envp = proc.envp_ptrs();
    // SAFETY: getpid has no preconditions.
    let parent = unsafe { libc::getpid() };
    let mut inp = [0i32; 2];
    let mut out = [0i32; 2];
    // SAFETY: two-element arrays, writable for the calls.
    unsafe {
        if libc::pipe2(inp.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
            return Err(answer::FAILED);
        }
        if libc::pipe2(out.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
            libc::close(inp[0]);
            libc::close(inp[1]);
            return Err(answer::FAILED);
        }
    }
    // SAFETY: the child runs only async-signal-safe calls on what was
    // prepared here.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        // SAFETY: our descriptors, closed once.
        unsafe {
            for fd in [inp[0], inp[1], out[0], out[1]] {
                libc::close(fd);
            }
        }
        return Err(answer::FAILED);
    }
    if pid == 0 {
        // SAFETY: the forked child.
        unsafe {
            child::reset_signals();
            fluxor_host_lane::confine::bind_to_parent(parent);
            libc::setpgid(0, 0);
            libc::close(inp[1]);
            libc::close(out[0]);
            if libc::dup2(inp[0], libc::STDIN_FILENO) < 0
                || libc::dup2(out[1], libc::STDOUT_FILENO) < 0
                || libc::dup2(out[1], libc::STDERR_FILENO) < 0
            {
                libc::_exit(113);
            }
            if !join.enter() {
                libc::_exit(125);
            }
            let lifeline = if join.isolated {
                child::enter_pid_namespace()
            } else {
                child::NO_FD
            };
            child::close_all_but(&[
                libc::STDIN_FILENO,
                libc::STDOUT_FILENO,
                libc::STDERR_FILENO,
                lifeline,
            ]);
            child::enter_as_workload(proc, parent, lifeline);
            child::exec_with(&argv, &envp, proc);
        }
    }
    // SAFETY: the child's ends, closed once in the parent.
    unsafe {
        libc::close(inp[0]);
        libc::close(out[1]);
    }
    set_nonblock(inp[1]);
    set_nonblock(out[0]);
    Ok(Kind::Exec {
        pid,
        stdin_w: inp[1],
        out_r: out[0],
    })
}

/// A terminal joined to the workload `slot`, `rows` by `cols`.
fn spawn_tty(slot: &HpSlot, cmd: &[u8], rows: u16, cols: u16) -> Result<Kind, i32> {
    let args = argv_of(cmd)?;
    let mut argv: Vec<*const libc::c_char> = args.iter().map(|c| c.as_ptr()).collect();
    argv.push(core::ptr::null());
    let join = slot.join()?;
    let proc = &slot.proc;
    let envp = proc.envp_ptrs();
    // SAFETY: getpid has no preconditions.
    let parent = unsafe { libc::getpid() };
    // SAFETY: the pseudo-terminal calls on descriptors made here.
    let (master, slave) = unsafe {
        let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        if master < 0 {
            return Err(answer::FAILED);
        }
        if libc::grantpt(master) != 0 || libc::unlockpt(master) != 0 {
            libc::close(master);
            return Err(answer::FAILED);
        }
        let mut pts = [0 as libc::c_char; 128];
        if libc::ptsname_r(master, pts.as_mut_ptr(), pts.len()) != 0 {
            libc::close(master);
            return Err(answer::FAILED);
        }
        let slave = libc::open(
            pts.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        );
        if slave < 0 {
            libc::close(master);
            return Err(answer::FAILED);
        }
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        libc::ioctl(master, libc::TIOCSWINSZ, &ws);
        (master, slave)
    };
    // SAFETY: the child runs only async-signal-safe calls.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        // SAFETY: our descriptors.
        unsafe {
            libc::close(master);
            libc::close(slave);
        }
        return Err(answer::FAILED);
    }
    if pid == 0 {
        // SAFETY: the forked child.
        unsafe {
            child::reset_signals();
            fluxor_host_lane::confine::bind_to_parent(parent);
            libc::close(master);
            if !join.enter() {
                libc::_exit(125);
            }
            let lifeline = if join.isolated {
                child::enter_pid_namespace()
            } else {
                child::NO_FD
            };
            libc::setsid();
            libc::ioctl(slave, libc::TIOCSCTTY, 0);
            libc::dup2(slave, libc::STDIN_FILENO);
            libc::dup2(slave, libc::STDOUT_FILENO);
            libc::dup2(slave, libc::STDERR_FILENO);
            if slave > 2 {
                libc::close(slave);
            }
            child::close_all_but(&[
                libc::STDIN_FILENO,
                libc::STDOUT_FILENO,
                libc::STDERR_FILENO,
                lifeline,
            ]);
            child::enter_as_workload(proc, parent, lifeline);
            child::exec_with(&argv, &envp, proc);
        }
    }
    // SAFETY: the child's end, closed in the parent.
    unsafe { libc::close(slave) };
    set_nonblock(master);
    Ok(Kind::Tty { pid, master })
}
