//! `fluxor-provider-terminal`: serve a graph's `cli_in` or `cli_out` on the
//! lane the runtime started it with, over the runtime's own terminal.
//!
//! The runtime starts this provider sharing its standard input and output
//! and its process group, with the terminal's interrupt keys and a
//! group-wide `SIGTERM` ignored (`Spec::terminal`): the runtime stops it.
//! Standard input is read and standard output and error are written on
//! blocking threads of their own, so a stopped terminal or a slow pipe
//! never holds the serve loop; they wake it through an `eventfd`. File
//! status flags of the inherited descriptors are never changed: the shell
//! that started the runtime shares them.

#![allow(
    unsafe_code,
    reason = "terminal modes, the eventfd and the foreground check are system calls with no safe \
              std equivalent"
)]

use std::collections::VecDeque;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use fluxor_host_lane::control::wants;
use fluxor_host_lane::provider::{self, Call, Handler, Identity, Outbox, Poll, Provider, Wake};
use fluxor_host_lane::ring::Push;
use fluxor_provider_terminal::stream::{read_stream, write_stream};
use fluxor_provider_terminal::{
    args_refusal, argv_record, input, output, Act, Args, Completion, Role, CHUNK, EXIT_CUT,
};

/// The most one read of standard input takes: what a pipe holds, so a bulk
/// stream costs one read per pipe's worth, cut into `CHUNK` records only as
/// it crosses the lane.
const STDIN_READ: usize = 64 * 1024;

/// Reads of standard input held ahead of the lane, at most: past them the
/// reader waits, which the terminal or pipe feels as a reader that is busy.
const STDIN_AHEAD: usize = 4;

/// Bytes queued for one output descriptor, at most: past them the provider
/// takes no more records for it, and the lane backs up to the application.
/// The writer takes all of them in one write.
const SINK_AHEAD: usize = 256 * 1024;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A wake-up the serve loop waits on beside its lane.
#[derive(Clone)]
struct Bell(RawFd);

impl Bell {
    fn new() -> Bell {
        // SAFETY: integer flags only.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            let _ = provider::unable("no eventfd for the serve loop's wake-up");
            std::process::exit(1);
        }
        Bell(fd)
    }

    fn ring(&self) {
        let one = 1u64.to_ne_bytes();
        // SAFETY: eight readable bytes, written whole or not at all.
        unsafe { libc::write(self.0, one.as_ptr().cast(), one.len()) };
    }

    fn quiet(&self) {
        let mut b = [0u8; 8];
        // SAFETY: eight writable bytes; non-blocking.
        unsafe { libc::read(self.0, b.as_mut_ptr().cast(), b.len()) };
    }
}

/// The terminal's modes as this provider found them, once it has changed
/// them; `RAW` says they are still to be put back. Both are read by the
/// hangup handler, so they are a static and an atomic, never a lock.
static FOUND: std::sync::OnceLock<libc::termios> = std::sync::OnceLock::new();
static RAW: AtomicBool = AtomicBool::new(false);

/// Put the terminal's modes back as found, once, if this provider changed
/// them: on its own exit, an exit from anywhere in it (`atexit`) and the
/// hangup it is sent when the runtime dies (`spawn::Launch::terminal`).
/// Async-signal-safe: an atomic swap and three system calls.
///
/// The one time they are left is when this process is in the background
/// of the terminal it set (its foreground another group's, the shell's
/// once the run is over): the modes are then that group's, and setting
/// them would stop this process with `SIGTTOU`. A terminal that is not
/// this process's controlling terminal (`ENOTTY`) has no foreground to
/// defer to, and is put back.
fn restore_modes() {
    if RAW.swap(false, Ordering::AcqRel) {
        put_back();
    }
}

/// Set the modes found, unless this process is in the background of the
/// terminal ([`restore_modes`]).
fn put_back() {
    let Some(t) = FOUND.get() else { return };
    // SAFETY: plain termios and process-group calls on descriptor 0, with
    // a termios that lives for the process.
    unsafe {
        let fg = libc::tcgetpgrp(libc::STDIN_FILENO);
        if fg < 0 || fg == libc::getpgrp() {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, t);
        }
    }
}

extern "C" fn restore_at_exit() {
    restore_modes();
}

/// The runtime died. The lane closes at the same moment, so another thread
/// may have claimed the restore and not yet made it: the process ends
/// here, so the modes are put back here whoever claimed them (setting them
/// twice is harmless).
extern "C" fn restore_on_hangup(_sig: libc::c_int) {
    RAW.store(false, Ordering::Release);
    put_back();
    // SAFETY: async-signal-safe; nothing of the process outlives it.
    unsafe { libc::_exit(128 + libc::SIGHUP) };
}

/// Character-at-a-time input with no local echo, when standard input is a
/// terminal: an interactive application gets each key as it is typed,
/// echoed once, by the application. Output processing and the interrupt
/// keys stay as they were. Every way this process ends puts them back
/// ([`restore_modes`]).
fn raw_modes() {
    // SAFETY: termios calls on descriptor 0 with a local filled by
    // tcgetattr before use; the handlers are plain extern "C" fns with no
    // captured state, installed before the modes change.
    unsafe {
        if libc::isatty(libc::STDIN_FILENO) != 1 {
            return;
        }
        let mut t: libc::termios = core::mem::zeroed();
        if libc::tcgetattr(libc::STDIN_FILENO, &mut t) != 0 || FOUND.set(t).is_err() {
            return;
        }
        libc::atexit(restore_at_exit);
        let mut sa: libc::sigaction = core::mem::zeroed();
        sa.sa_sigaction = restore_on_hangup as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGHUP, &sa, core::ptr::null_mut());
        let mut raw = t;
        raw.c_lflag &= !(libc::ICANON | libc::ECHO);
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;
        RAW.store(true, Ordering::Release);
        libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw);
    }
}

/// Puts the modes back when dropped: a panic unwinding out of the serve
/// loop included.
struct Modes;

impl Drop for Modes {
    fn drop(&mut self) {
        restore_modes();
    }
}

// ── cli_in ──────────────────────────────────────────────────────────────────

#[derive(Default)]
struct Ahead {
    pieces: VecDeque<Vec<u8>>,
    /// Bytes of the front piece already sent.
    sent: usize,
    eof: bool,
}

struct In {
    args: Args,
    bell: Bell,
    /// The argument record, until sent (or the output ended without it).
    argv: Option<Vec<u8>>,
    stdin: Arc<(Mutex<Ahead>, Condvar)>,
    stdin_ended: bool,
}

impl In {
    fn start(args: Args, argv: Vec<u8>) -> (In, Option<Modes>) {
        let bell = Bell::new();
        let stdin: Arc<(Mutex<Ahead>, Condvar)> = Arc::default();
        let modes = if args.wired[input::STDIN] {
            raw_modes();
            let modes = Modes;
            let (q, b) = (Arc::clone(&stdin), bell.clone());
            std::thread::spawn(move || {
                let mut buf = vec![0u8; STDIN_READ];
                while let Some(n) = read_stream(libc::STDIN_FILENO, &mut buf) {
                    let (m, cv) = &*q;
                    let mut a = lock(m);
                    while a.pieces.len() >= STDIN_AHEAD {
                        a = cv
                            .wait(a)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                    a.pieces.push_back(buf[..n].to_vec());
                    drop(a);
                    b.ring();
                }
                lock(&q.0).eof = true;
                b.ring();
            });
            Some(modes)
        } else {
            lock(&stdin.0).eof = true;
            None
        };
        (
            In {
                args,
                bell,
                argv: Some(argv),
                stdin,
                stdin_ended: false,
            },
            modes,
        )
    }
}

impl Handler for In {
    fn call(&mut self, _call: &Call<'_>, _out: &mut [u8]) -> (i32, usize) {
        (fluxor_abi::answer::UNKNOWN_OP, 0)
    }

    fn wake(&self) -> Wake {
        Wake {
            fd: Some(self.bell.0),
            within: Duration::from_secs(1),
        }
    }

    fn poll(&mut self, out: &mut Outbox<'_>) -> Poll {
        self.bell.quiet();
        let mut moved = false;
        if let Some(rec) = self.argv.take() {
            if self.args.wired[input::ARGS] && !rec.is_empty() {
                match out.send(input::ARGS, &rec) {
                    Ok(()) => {}
                    Err(Push::Full) => {
                        self.argv = Some(rec);
                        return Poll::Holding;
                    }
                    // Refused at launch (`args_refusal`): never here.
                    Err(e) => {
                        fluxor_host_lane::error!(
                            "the arguments ({} bytes) did not cross `args_out`: {e:?}",
                            rec.len()
                        );
                        std::process::exit(1);
                    }
                }
            }
            let _ = out.end(input::ARGS);
            moved = true;
        }
        if self.stdin_ended {
            return if moved { Poll::Busy } else { Poll::Idle };
        }
        let (m, cv) = &*self.stdin;
        let mut a = lock(m);
        // Each read crosses as `CHUNK` records, as many as the ring takes.
        while let Some(len) = a.pieces.front().map(Vec::len) {
            let at = a.sent;
            let end = (at + CHUNK).min(len);
            match out.send(input::STDIN, &a.pieces[0][at..end]) {
                Ok(()) | Err(Push::TooBig | Push::Hostile) => {
                    moved = true;
                    if end == len {
                        a.pieces.pop_front();
                        a.sent = 0;
                        cv.notify_one();
                    } else {
                        a.sent = end;
                    }
                }
                Err(Push::Full) => return Poll::Holding,
            }
        }
        if a.eof {
            drop(a);
            self.stdin_ended = true;
            let _ = out.end(input::STDIN);
            moved = true;
        }
        if moved {
            Poll::Busy
        } else {
            Poll::Idle
        }
    }
}

// ── cli_out ─────────────────────────────────────────────────────────────────

#[derive(Default)]
struct Queue {
    frames: VecDeque<Vec<u8>>,
}

/// One output descriptor: the queue this provider fills and the thread
/// that empties it. `pushed` against `delivered` (frames whose every byte
/// the descriptor took, or that were dropped once its reader had gone) is
/// what says the descriptor is settled; an empty queue alone does not,
/// since the thread takes a frame off before writing it.
struct Sink {
    queue: Arc<(Mutex<Queue>, Condvar)>,
    queued: Arc<AtomicUsize>,
    pushed: u64,
    delivered: Arc<AtomicU64>,
    gone: Arc<AtomicBool>,
}

impl Sink {
    fn start(fd: RawFd, bell: &Bell) -> Sink {
        let queue: Arc<(Mutex<Queue>, Condvar)> = Arc::default();
        let queued = Arc::new(AtomicUsize::new(0));
        let delivered = Arc::new(AtomicU64::new(0));
        let gone = Arc::new(AtomicBool::new(false));
        let (q, n, d, g, b) = (
            Arc::clone(&queue),
            Arc::clone(&queued),
            Arc::clone(&delivered),
            Arc::clone(&gone),
            bell.clone(),
        );
        // Every frame queued is taken at once and written in one go.
        std::thread::spawn(move || {
            let mut batch: Vec<u8> = Vec::new();
            loop {
                let frames = {
                    let (m, cv) = &*q;
                    let mut s = lock(m);
                    while s.frames.is_empty() {
                        s = cv
                            .wait(s)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                    std::mem::take(&mut s.frames)
                };
                batch.clear();
                for f in &frames {
                    batch.extend_from_slice(f);
                }
                if !g.load(Ordering::Acquire) && !write_stream(fd, &batch) {
                    // The reader hung up: nothing more can be delivered.
                    g.store(true, Ordering::Release);
                }
                n.fetch_sub(batch.len(), Ordering::AcqRel);
                d.fetch_add(frames.len() as u64, Ordering::Release);
                b.ring();
            }
        });
        Sink {
            queue,
            queued,
            pushed: 0,
            delivered,
            gone,
        }
    }

    fn push(&mut self, rec: &[u8]) {
        let (m, cv) = &*self.queue;
        let mut s = lock(m);
        s.frames.push_back(rec.to_vec());
        self.queued.fetch_add(rec.len(), Ordering::AcqRel);
        self.pushed += 1;
        cv.notify_one();
    }

    fn room(&self) -> bool {
        self.queued.load(Ordering::Acquire) < SINK_AHEAD
    }

    fn settled(&self) -> bool {
        self.delivered.load(Ordering::Acquire) == self.pushed
    }

    fn gone(&self) -> bool {
        self.gone.load(Ordering::Acquire)
    }
}

/// One file port's file: written as `<name>.part` beside where it goes,
/// and renamed into place once its stream ended whole, so a file there is
/// always a whole stream.
struct FileOut {
    part: std::path::PathBuf,
    whole: std::path::PathBuf,
    file: Option<std::fs::File>,
}

impl FileOut {
    /// Start the file port `i` writes under `dir`, any file an earlier run
    /// left there removed first.
    fn start(dir: &std::path::Path, i: usize) -> std::io::Result<FileOut> {
        let name = output::file_name(i).unwrap_or("file");
        let whole = dir.join(name);
        let part = dir.join(format!("{name}.part"));
        std::fs::create_dir_all(dir)?;
        match std::fs::remove_file(&whole) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let file = std::fs::File::create(&part)?;
        Ok(FileOut {
            part,
            whole,
            file: Some(file),
        })
    }

    /// Write `rec`; `false` once the file cannot be written, which loses
    /// the stream.
    fn write(&mut self, rec: &[u8]) -> bool {
        use std::io::Write as _;
        let written = self.file.as_mut().is_some_and(|f| f.write_all(rec).is_ok());
        if !written {
            self.file = None;
        }
        written
    }

    /// The stream ended: put the file in place when it is whole, else drop
    /// it. `false` when it is not in place.
    fn finish(&mut self, cut: bool) -> bool {
        let file = self.file.take();
        let placed = !cut
            && file.is_some_and(|f| f.sync_all().is_ok())
            && std::fs::rename(&self.part, &self.whole).is_ok();
        if !placed {
            let _ = std::fs::remove_file(&self.part);
        }
        placed
    }
}

struct Out {
    bell: Bell,
    stdout: Option<Sink>,
    stderr: Option<Sink>,
    files: Vec<Option<FileOut>>,
    end: Completion,
}

impl Out {
    fn start(args: &Args) -> Result<Out, String> {
        let bell = Bell::new();
        let stdout = args.wired[output::BYTES].then(|| Sink::start(libc::STDOUT_FILENO, &bell));
        let stderr = args.wired[output::ERR].then(|| Sink::start(libc::STDERR_FILENO, &bell));
        let mut files = Vec::with_capacity(output::FILES);
        for i in output::FIRST_FILE..output::COUNT {
            files.push(match (&args.files_dir, args.wired[i]) {
                (Some(dir), true) => Some(
                    FileOut::start(std::path::Path::new(dir), i)
                        .map_err(|e| format!("`{}` under {dir}: {e}", output::NAMES[i]))?,
                ),
                _ => None,
            });
        }
        Ok(Out {
            bell,
            stdout,
            stderr,
            files,
            end: Completion::new(&args.wired),
        })
    }

    fn file(&mut self, i: usize) -> Option<&mut FileOut> {
        let k = i.checked_sub(output::FIRST_FILE)?;
        self.files.get_mut(k)?.as_mut()
    }

    /// Wait, at most `limit`, until every frame taken is on its
    /// descriptor (or its reader has gone); `false` when some is not.
    fn settle_within(&self, limit: Duration) -> bool {
        let until = std::time::Instant::now() + limit;
        loop {
            let settled = self.stdout.as_ref().is_none_or(Sink::settled)
                && self.stderr.as_ref().is_none_or(Sink::settled);
            if settled {
                return true;
            }
            if std::time::Instant::now() >= until {
                return false;
            }
            self.bell.quiet();
            fluxor_host_lane::control::wait_either(-1, Some(self.bell.0), Duration::from_millis(5));
        }
    }

    fn act(&mut self, out: &mut Outbox<'_>) {
        if self.stdout.as_ref().is_some_and(Sink::gone) {
            self.end.reader_gone();
        }
        let delivered = self.stdout.as_ref().is_none_or(Sink::settled)
            && self.stderr.as_ref().is_none_or(Sink::settled);
        match self.end.act(delivered) {
            Act::Wait => {}
            Act::Settle => {
                out.settle();
                // An exit may already be due.
                self.act(out);
            }
            Act::Exit(code) => out.exit(code),
        }
    }
}

impl Handler for Out {
    fn call(&mut self, _call: &Call<'_>, _out: &mut [u8]) -> (i32, usize) {
        (fluxor_abi::answer::UNKNOWN_OP, 0)
    }

    fn takes(&self, i: usize) -> bool {
        match i {
            output::BYTES => self.stdout.as_ref().is_none_or(Sink::room),
            output::ERR => self.stderr.as_ref().is_none_or(Sink::room),
            _ => true,
        }
    }

    fn record(&mut self, i: usize, rec: &[u8], out: &mut Outbox<'_>) {
        match i {
            output::BYTES => {
                if let Some(s) = self.stdout.as_mut() {
                    s.push(rec);
                }
            }
            output::ERR => {
                if let Some(s) = self.stderr.as_mut() {
                    s.push(rec);
                }
            }
            output::EXIT => {
                self.end.exit_bytes(rec);
                if let Some(code) = self.end.code() {
                    fluxor_host_lane::info!("[cli] exit code latched: {code}");
                }
                self.act(out);
            }
            _ => {
                let lost = self.file(i).is_some_and(|f| !f.write(rec));
                if lost {
                    fluxor_host_lane::error!(
                        "[cli] `{}` could not be written: its file is lost",
                        output::NAMES[i]
                    );
                    self.end.lost();
                }
            }
        }
    }

    fn ended(&mut self, i: usize, cut: bool, out: &mut Outbox<'_>) {
        if cut {
            fluxor_host_lane::error!(
                "[cli] `{}` ended short of its whole",
                output::NAMES.get(i).copied().unwrap_or("?")
            );
        }
        let lost = self.file(i).is_some_and(|f| !f.finish(cut));
        self.end.ended(i, cut || lost);
        self.act(out);
    }

    fn wake(&self) -> Wake {
        Wake {
            fd: Some(self.bell.0),
            within: Duration::from_secs(1),
        }
    }

    fn poll(&mut self, out: &mut Outbox<'_>) -> Poll {
        self.bell.quiet();
        self.act(out);
        Poll::Idle
    }
}

fn main() {
    let module = provider::module();
    let Some(role) = Role::of(module.as_deref()) else {
        let _ = provider::unable(&format!(
            "serves `cli_in` or `cli_out`, and was told {module:?}"
        ));
        std::process::exit(1);
    };
    let args = match Args::parse(role, &provider::args()) {
        Ok(a) => a,
        Err(why) => {
            let _ = provider::unable(&format!("argument refused: {why}"));
            std::process::exit(1);
        }
    };
    let told = match provider::told() {
        Ok(t) => t,
        Err(why) => {
            let _ = provider::unable(&format!("what the runtime told it is refused: {why}"));
            std::process::exit(1);
        }
    };
    let ports = match provider::sized_ports(role.ports(), &told) {
        Ok(p) => p,
        Err(why) => {
            let _ = provider::unable(&format!("its port table as told: {why}"));
            std::process::exit(1);
        }
    };
    let argv = argv_record(&told);
    if role == Role::In {
        // Arguments the edge cannot carry are refused at launch, loudly,
        // never delivered as none.
        if let Some(why) = args_refusal(argv.len(), &ports, &args.wired) {
            let _ = provider::unable(&why);
            std::process::exit(1);
        }
    }
    let id = Identity {
        contracts: &[],
        ports: role.ports(),
        requires: 0,
        wants: wants::ENDS,
    };
    let mut lane = match Provider::connect(&id) {
        Ok(l) => l,
        Err(e) => {
            fluxor_host_lane::error!("{e}");
            std::process::exit(1);
        }
    };
    let served = match role {
        Role::In => {
            let (mut h, modes) = In::start(args, argv);
            let served = lane.serve(&mut h);
            drop(modes);
            served
        }
        Role::Out => {
            let mut h = match Out::start(&args) {
                Ok(h) => h,
                Err(why) => {
                    let _ = provider::unable(&why);
                    std::process::exit(1);
                }
            };
            // Stopped: what the runtime committed reaches the descriptors
            // before the provider exits, within the stop's grace; output
            // that does not is lost, and said so.
            let served = lane.serve(&mut h).and_then(|()| lane.drain_ports(&mut h));
            if !h.settle_within(Duration::from_millis(
                fluxor_contracts::host_lane::STOP_GRACE_MS * 4 / 5,
            )) {
                fluxor_host_lane::error!(
                    "[cli] output did not reach its descriptor before the stop"
                );
                std::process::exit(EXIT_CUT);
            }
            served
        }
    };
    if let Err(e) = served {
        fluxor_host_lane::error!("{e}");
        std::process::exit(1);
    }
}
