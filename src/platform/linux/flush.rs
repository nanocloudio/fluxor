// ── Flushes that do not hold the scheduler ──────────────────────────────────
//
// Every module of a process host steps on one thread, so an `fsync(2)` made
// there stops the node for as long as the device takes. `FSYNC_SUBMIT` hands
// the call to one of a few worker threads instead, and `FSYNC_POLL` reads
// what became of it.
//
// What each open file holds ([`State`]) is numbers: every submit is
// numbered, a flush covers the submits made before it began, and a submit is
// durable once a flush covering it has succeeded. A ticket is the open's id
// and its submit's number, so there is no table of tickets to size, and one
// that was good answers so for as long as its file is open.
//
//   * One flush at a time on an open file. Linux reports a write-back error
//     once for each open file description: of two flushes that overlap, one
//     can take the error and the other answer 0 for the bytes that were
//     lost. A submit made during a flush waits for the next, and a flush the
//     scheduler thread makes itself ([`OpenFile::flush_now`]) waits for the
//     one under way.
//   * A failure stays until the file closes. The error was reported and
//     forgotten, so a later `fsync(2)` could answer 0 for the same lost
//     bytes; none is made.
//
// A worker touches this file's state and the descriptor it shares, and no
// kernel table: it leaves the file on the ended list and rings the domain
// loop, which reads the list after its wait (`providers::collect_flushes`)
// and wakes the modules waiting. The queue holds a file at most once and a
// closed one never, so the open files bound it.
//
// Lock order: a file's state, then the pool.

use std::collections::VecDeque;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use crate::arch::atomic::{AtomicU32, Ordering};
use crate::kernel::sys::answer;

/// The worker threads, and so the most flushes the device is given at once.
/// They start with the first submit: a node that submits none has none.
const FLUSH_THREADS: usize = 32;

/// Lock `m`. What it guards is whole between statements, so a thread that
/// panicked holding it left nothing half-made.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One open file: its descriptor, shared with the worker flushing it, and
/// where its flushes stand.
pub(super) struct OpenFile {
    fd: OwnedFd,
    /// Names this open among all the node has made, in its tickets.
    id: u32,
    /// The slot that holds it.
    slot: usize,
    state: Mutex<State>,
    /// A flush ended.
    ended: Condvar,
}

#[derive(Default)]
struct State {
    /// The last submit's number; 0 before the first.
    submitted: u64,
    /// Every submit to this number is durable.
    good: u64,
    /// A flush is under way.
    running: bool,
    /// The file is in the pool's queue.
    queued: bool,
    /// The slot let go of the file: nothing more is flushed for it.
    closed: bool,
    /// What a failed flush answered, and everything asked since.
    failed: Option<i32>,
}

/// What [`OpenFile::poll`] finds of a ticket. The number is its submit's.
pub(super) enum Polled {
    Durable(u64),
    Pending(u64),
    /// Its flush failed, or it is no ticket of this open.
    Refused(i32),
}

impl OpenFile {
    pub(super) fn new(fd: OwnedFd, slot: usize) -> Arc<Self> {
        static NEXT_ID: AtomicU32 = AtomicU32::new(1);
        Arc::new(OpenFile {
            fd,
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            slot,
            state: Mutex::default(),
            ended: Condvar::new(),
        })
    }

    pub(super) fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub(super) fn id(&self) -> u32 {
        self.id
    }

    /// The last submit's number: what is written now comes after it.
    pub(super) fn submitted(&self) -> u64 {
        lock(&self.state).submitted
    }

    /// What a failed flush left the file answering.
    pub(super) fn failure(&self) -> Option<i32> {
        lock(&self.state).failed
    }

    /// Whether submit `number` has its answer.
    pub(super) fn settled(&self, number: u64) -> bool {
        let st = lock(&self.state);
        number <= st.good || st.failed.is_some()
    }

    /// Ask for a flush that begins after this call. Its ticket, or `RETRY`
    /// when there is no thread to make it.
    pub(super) fn submit(self: &Arc<Self>) -> Result<u64, i32> {
        if !start_workers() {
            return Err(answer::RETRY);
        }
        let mut st = lock(&self.state);
        if let Some(refused) = st.failed {
            return Err(refused);
        }
        st.submitted += 1;
        // One under way does not cover this submit: its end queues the next.
        if !st.running && !st.queued {
            st.queued = true;
            enqueue(self);
        }
        Ok(u64::from(self.id) << 32 | (st.submitted & u64::from(u32::MAX)))
    }

    pub(super) fn poll(&self, ticket: u64) -> Polled {
        let st = lock(&self.state);
        // The ticket carries its number's low half; the number is the last
        // submit with that half.
        let behind = (st.submitted as u32).wrapping_sub(ticket as u32);
        let number = match st.submitted.checked_sub(u64::from(behind)) {
            Some(n) if n != 0 && ticket >> 32 == u64::from(self.id) => n,
            _ => return Polled::Refused(answer::INVALID),
        };
        if number <= st.good {
            return Polled::Durable(number);
        }
        match st.failed {
            Some(refused) => Polled::Refused(refused),
            None => Polled::Pending(number),
        }
    }

    /// Flush on this thread, after the flush under way if there is one.
    pub(super) fn flush_now(self: &Arc<Self>) -> Result<(), i32> {
        let covers = {
            let mut st = lock(&self.state);
            while st.running {
                st = self.ended.wait(st).unwrap_or_else(PoisonError::into_inner);
            }
            if let Some(refused) = st.failed {
                return Err(refused);
            }
            st.running = true;
            st.submitted
        };
        self.flush(covers)
    }

    /// The slot lets go of the file. A flush under way ends on its own, on
    /// the descriptor it shares.
    pub(super) fn close(self: &Arc<Self>) {
        let queued = {
            let mut st = lock(&self.state);
            st.closed = true;
            core::mem::take(&mut st.queued)
        };
        if queued {
            lock(&POOL).queue.retain(|f| !Arc::ptr_eq(f, self));
        }
    }

    /// Begin the flush a worker took the file off the queue for: the last
    /// submit it covers, or `None` when it is no longer wanted.
    fn begin(&self) -> Option<u64> {
        let mut st = lock(&self.state);
        // A flush on the scheduler thread under way queues what it leaves.
        if st.closed || st.running || st.failed.is_some() || st.submitted == st.good {
            st.queued = false;
            return None;
        }
        st.queued = false;
        st.running = true;
        Some(st.submitted)
    }

    /// Make the flush `running` was set for, and settle the submits to
    /// `covers` by it.
    fn flush(self: &Arc<Self>, covers: u64) -> Result<(), i32> {
        // SAFETY: a descriptor this value owns.
        let result = if unsafe { libc::fsync(self.fd()) } == 0 {
            Ok(())
        } else {
            let e = std::io::Error::last_os_error();
            crate::error!(
                "[fs] a flush failed ({e}): that file's fences fail until it is closed, and what \
                 it was given since its last good one must be written again"
            );
            // The rest answer as one: an answer that asks for the call
            // again must not stay with the file.
            use fluxor_host_lane::answer::{host_errno_of, registered};
            Err(match host_errno_of(&e).map(registered) {
                Some(answer::NO_SPACE) => answer::NO_SPACE,
                _ => answer::IO_FAILED,
            })
        };
        let settled = {
            let mut st = lock(&self.state);
            st.running = false;
            let waited_on = st.submitted > st.good && !st.closed;
            match result {
                Ok(()) => st.good = covers,
                Err(refused) => st.failed = Some(refused),
            }
            if st.submitted > st.good && st.failed.is_none() && !st.closed && !st.queued {
                st.queued = true;
                enqueue(self);
            }
            waited_on
        };
        self.ended.notify_all();
        if settled {
            lock(&POOL).ended.push((self.slot, self.id));
            super::wait::wake();
        }
        result
    }
}

/// The work between the scheduler thread and the workers.
struct Pool {
    /// Files with a submit no flush covers yet.
    queue: VecDeque<Arc<OpenFile>>,
    /// The slot and id of each file a flush ended on since the domain loop
    /// last looked.
    ended: Vec<(usize, u32)>,
    workers: usize,
}

static POOL: Mutex<Pool> = Mutex::new(Pool {
    queue: VecDeque::new(),
    ended: Vec::new(),
    workers: 0,
});
/// A file joined the queue.
static QUEUED: Condvar = Condvar::new();

fn enqueue(file: &Arc<OpenFile>) {
    lock(&POOL).queue.push_back(file.clone());
    QUEUED.notify_one();
}

/// The files a flush ended on since the last call: their slots and ids.
pub(super) fn take_ended() -> Vec<(usize, u32)> {
    core::mem::take(&mut lock(&POOL).ended)
}

/// Start the workers, once. False when the host gives the process no thread
/// at all; the next submit tries again.
fn start_workers() -> bool {
    let mut pool = lock(&POOL);
    if pool.workers == 0 {
        super::stop::without_stop_signals(|| {
            for i in 0..FLUSH_THREADS {
                let spawned = std::thread::Builder::new()
                    .name(format!("fx-flush-{i}"))
                    .spawn(work);
                match spawned {
                    Ok(_) => pool.workers += 1,
                    Err(e) => {
                        crate::error!("[fs] {i} of {FLUSH_THREADS} flush threads started: {e}");
                        break;
                    }
                }
            }
        });
    }
    pool.workers != 0
}

/// A worker: flush the file at the head of the queue, for the life of the
/// process. One the process ends in the middle of was promised to nobody.
fn work() {
    loop {
        let file = {
            let mut pool = lock(&POOL);
            loop {
                if let Some(f) = pool.queue.pop_front() {
                    break f;
                }
                pool = QUEUED.wait(pool).unwrap_or_else(PoisonError::into_inner);
            }
        };
        if let Some(covers) = file.begin() {
            // The outcome is in the file's state, for whoever polls.
            let _ = file.flush(covers);
        }
    }
}
