//! The Linux binding of one lane ring (`fluxor_contracts::host_lane::ring`):
//! the ring's region is a `memfd` both processes map, sealed
//! `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` before the peer sees it, so
//! its size is fixed for good; the receiving side checks the seals, the size
//! and the header before it maps it. The layout, the record framing and the
//! capacity rule are the contract's, re-exported here.
//!
//! Each side keeps private copies of the capacity, the maximum and its own
//! index, and treats the mapping as hostile: the peer's index must be
//! monotonic and within capacity, a record's length is read once, and its
//! bytes are copied out before anything parses them.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

use fluxor_contracts::host_lane::note;
pub use fluxor_contracts::host_lane::ring::{
    capacity_for, capacity_noted, capacity_ok, capacity_with, footprint, CAPACITY_MAX, HEADER,
    MAGIC, NOTE, OFF_ASKED, OFF_BEHIND, OFF_CAP, OFF_CONS, OFF_MAX, OFF_PROD, OFF_READ, OFF_ROOM,
    OFF_WAIT, PAD,
};

/// The seals a ring's `memfd` carries before the peer sees it: its size is
/// fixed and the seals themselves are.
const SEALS: libc::c_int = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;

/// Why a ring could not be made or attached, or what the peer did to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingError {
    /// The system refused the `memfd`, its seals or the mapping (errno).
    Os(i32),
    /// The descriptor is not a ring this side can trust: unsealed, the
    /// wrong size, the wrong magic, or a header that disagrees with the
    /// channel it was offered for.
    Shape,
    /// The peer moved an index backwards, past capacity, or wrote a record
    /// the header does not admit.
    Hostile,
}

/// A shared mapping of one ring, unmapped on drop.
struct Mapping {
    base: *mut u8,
    len: usize,
}

// SAFETY: the mapping is plain shared memory; every access through it is
// either an atomic or a copy, and each side holds its half on one thread at
// a time.
unsafe impl Send for Mapping {}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: `base`/`len` are the mapping `mmap` returned, unmapped once.
        unsafe { libc::munmap(self.base.cast(), self.len) };
    }
}

impl Mapping {
    fn map(fd: &OwnedFd, len: usize) -> Result<Mapping, RingError> {
        // SAFETY: a fresh shared mapping of an fd we hold, of the length its
        // size was checked or set to; MAP_FAILED is checked below.
        let p = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(RingError::Os(errno()));
        }
        Ok(Mapping {
            base: p.cast(),
            len,
        })
    }

    fn u64_at(&self, off: usize) -> &AtomicU64 {
        // SAFETY: `off` is 8-aligned inside the page-aligned header, which
        // lives as long as `self`.
        unsafe { &*self.base.add(off).cast::<AtomicU64>() }
    }

    fn u32_at(&self, off: usize) -> &AtomicU32 {
        // SAFETY: as `u64_at`, 4-aligned.
        unsafe { &*self.base.add(off).cast::<AtomicU32>() }
    }

    fn data(&self) -> *mut u8 {
        // SAFETY: the data area starts at HEADER inside the mapping.
        unsafe { self.base.add(HEADER) }
    }
}

fn errno() -> i32 {
    crate::answer::last_host_errno()
}

/// Make a ring for a channel of `max_record` holding `want` bytes
/// ([`capacity_with`]): a sealed `memfd` holding the header and the data
/// area, and its mapping. Returns the descriptor to hand the peer and the
/// producer or consumer half this side keeps.
fn create(max_record: u32, want: usize) -> Result<(OwnedFd, Mapping, u64), RingError> {
    let cap = capacity_with(max_record, want);
    let len = HEADER + cap;
    // SAFETY: a static NUL-terminated name and flags; the result is checked.
    let raw = unsafe {
        libc::memfd_create(
            c"fluxor-lane".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if raw < 0 {
        return Err(RingError::Os(errno()));
    }
    // SAFETY: `raw` is a descriptor memfd_create just returned to us.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: integer arguments on a descriptor we own.
    if unsafe { libc::ftruncate(fd.as_raw_fd(), len as libc::off_t) } != 0 {
        return Err(RingError::Os(errno()));
    }
    // SAFETY: as above.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } != 0 {
        return Err(RingError::Os(errno()));
    }
    let map = Mapping::map(&fd, len)?;
    // SAFETY: the header's first bytes, inside the fresh mapping.
    unsafe {
        core::ptr::copy_nonoverlapping(MAGIC.as_ptr(), map.base, 4);
    }
    map.u32_at(OFF_CAP).store(cap as u32, Ordering::Relaxed);
    map.u32_at(OFF_MAX).store(max_record, Ordering::Relaxed);
    map.u64_at(OFF_PROD).store(0, Ordering::Relaxed);
    map.u64_at(OFF_CONS).store(0, Ordering::Relaxed);
    map.u32_at(OFF_WAIT).store(0, Ordering::Relaxed);
    map.u32_at(OFF_ROOM).store(0, Ordering::Relaxed);
    map.u64_at(OFF_READ).store(0, Ordering::Relaxed);
    map.u64_at(OFF_BEHIND).store(0, Ordering::Relaxed);
    map.u32_at(OFF_ASKED).store(0, Ordering::Relaxed);
    fence(Ordering::Release);
    Ok((fd, map, cap as u64))
}

/// Map a ring the peer made for a channel of `max_record`, refusing one
/// that is not sealed, whose data area is not one such a ring may have
/// ([`capacity_ok`]), not the size its header states, or whose header
/// disagrees with the channel.
fn attach(fd: &OwnedFd, max_record: u32) -> Result<(Mapping, u64), RingError> {
    // SAFETY: integer arguments on a descriptor we hold.
    let seals = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
    if seals < 0 || seals & SEALS != SEALS {
        return Err(RingError::Shape);
    }
    // SAFETY: `st` is a writable stat for the call.
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    // SAFETY: as above.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(RingError::Os(errno()));
    }
    let size = st.st_size as usize;
    let cap = size.saturating_sub(HEADER);
    if size < HEADER || !capacity_ok(max_record, cap) {
        return Err(RingError::Shape);
    }
    let map = Mapping::map(fd, size)?;
    let mut magic = [0u8; 4];
    // SAFETY: the header's first bytes, inside the mapping.
    unsafe { core::ptr::copy_nonoverlapping(map.base, magic.as_mut_ptr(), 4) };
    let hdr_cap = map.u32_at(OFF_CAP).load(Ordering::Acquire) as usize;
    let hdr_max = map.u32_at(OFF_MAX).load(Ordering::Acquire);
    if magic != MAGIC || hdr_cap != cap || hdr_max != max_record {
        return Err(RingError::Shape);
    }
    Ok((map, cap as u64))
}

/// What the producer at `head` passes over at the end of a data area of
/// `cap` bytes before `need` bytes: a record is never split.
fn pad_before(cap: u64, head: u64, need: u64) -> u64 {
    let to_end = cap - head % cap;
    if to_end < need {
        to_end
    } else {
        0
    }
}

/// The producing half of a ring.
pub struct Producer {
    map: Mapping,
    cap: u64,
    max: u32,
    head: u64,
    seen_tail: u64,
    /// Room no event is committed into ([`Producer::keep_room_for_notes`]).
    kept: u64,
}

/// Why a record was not committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Push {
    /// No room for it whole now.
    Full,
    /// Longer than the channel's maximum: it never fits.
    TooBig,
    /// The consumer's index is not one a consumer could have written.
    Hostile,
}

impl Producer {
    /// Make a ring for a channel of `max_record` this side produces into,
    /// of the least capacity; the descriptor goes to the consumer.
    pub fn create(max_record: u32) -> Result<(Producer, OwnedFd), RingError> {
        Producer::with_capacity(max_record, 0)
    }

    /// As [`Producer::create`], holding `want` bytes ([`capacity_with`]).
    pub fn with_capacity(max_record: u32, want: usize) -> Result<(Producer, OwnedFd), RingError> {
        let (fd, map, cap) = create(max_record, want)?;
        Ok((Producer::over(map, cap, max_record), fd))
    }

    /// Produce into a ring the consumer made.
    pub fn attach(fd: &OwnedFd, max_record: u32) -> Result<Producer, RingError> {
        let (map, cap) = attach(fd, max_record)?;
        let p = Producer::over(map, cap, max_record);
        let tail = p.map.u64_at(OFF_CONS).load(Ordering::Acquire);
        let head = p.map.u64_at(OFF_PROD).load(Ordering::Acquire);
        if head != 0 || tail != 0 {
            return Err(RingError::Shape);
        }
        Ok(p)
    }

    fn over(map: Mapping, cap: u64, max: u32) -> Producer {
        Producer {
            map,
            cap,
            max,
            head: 0,
            seen_tail: 0,
            kept: 0,
        }
    }

    /// The channel's largest record.
    pub fn max_record(&self) -> u32 {
        self.max
    }

    /// This ring is a dynamic lane's UP ring: what it holds beyond the room
    /// an event and its note take once it has drained is kept for notes
    /// alone ([`Producer::commit_note`]), up to [`note::ROOM`].
    pub fn keep_room_for_notes(&mut self) {
        let least = capacity_for(self.max) + footprint(note::MAX);
        self.kept = self.cap.saturating_sub(least as u64).min(note::ROOM as u64);
    }

    /// Commit `rec` whole, or refuse it whole.
    pub fn push(&mut self, rec: &[u8]) -> Result<(), Push> {
        self.commit(None, Some(rec))
    }

    /// Commit a note and the event it goes with: the note, then the event,
    /// seen by the consumer together or not at all. Either may be absent.
    pub fn commit(&mut self, note: Option<&[u8]>, rec: Option<&[u8]>) -> Result<(), Push> {
        let kept = self.kept;
        self.place(note, rec, kept)
    }

    /// Commit a note alone, into the room kept for notes when there is no
    /// other.
    pub fn commit_note(&mut self, note: &[u8]) -> Result<(), Push> {
        self.place(Some(note), None, 0)
    }

    /// Whether [`Producer::commit_note`] would take a note of `len` bytes
    /// now.
    pub fn takes_note(&self, len: usize) -> bool {
        let mut room = self.view();
        room.kept = 0;
        room.fits_both(Some(len), None)
    }

    fn place(&mut self, note: Option<&[u8]>, rec: Option<&[u8]>, kept: u64) -> Result<(), Push> {
        if rec.is_some_and(|r| r.len() > self.max as usize)
            || note.is_some_and(|n| n.len() > note::MAX)
        {
            return Err(Push::TooBig);
        }
        let tail = self.map.u64_at(OFF_CONS).load(Ordering::Acquire);
        if tail < self.seen_tail || tail > self.head {
            return Err(Push::Hostile);
        }
        self.seen_tail = tail;
        let mut plan = View {
            cap: self.cap,
            max: self.max,
            head: self.head,
            tail,
            kept,
        };
        if !plan.fits_both(note.map(<[u8]>::len), rec.map(<[u8]>::len)) {
            return Err(Push::Full);
        }
        if let Some(n) = note {
            self.write(NOTE, n);
        }
        if let Some(r) = rec {
            self.write(0, r);
        }
        debug_assert_eq!(self.head, plan.head, "written where it was planned");
        self.map
            .u64_at(OFF_PROD)
            .store(self.head, Ordering::Release);
        Ok(())
    }

    /// Write `bytes` after what was last written, `mark` in their length:
    /// the consumer sees nothing of them until the index is stored. The
    /// caller has checked that they fit.
    fn write(&mut self, mark: u32, bytes: &[u8]) {
        let need = footprint(bytes.len()) as u64;
        let pad = pad_before(self.cap, self.head, need);
        let data = self.map.data();
        let mut at = (self.head % self.cap) as usize;
        if pad > 0 {
            // SAFETY: `at + 4 <= cap`: positions and the capacity are
            // multiples of 4 and `at < cap`.
            unsafe { core::ptr::write_volatile(data.add(at).cast::<u32>(), PAD.to_le()) };
            at = 0;
        }
        // SAFETY: `at + need <= cap` (`pad_before`), and the bytes between
        // the consumer's index and ours are this side's to write, which the
        // caller checked these are among.
        unsafe {
            core::ptr::write_volatile(
                data.add(at).cast::<u32>(),
                (bytes.len() as u32 | mark).to_le(),
            );
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), data.add(at + 4), bytes.len());
        }
        self.head += pad + need;
    }

    /// The records committed here and never taken, in order, now that the
    /// consumer is gone: from where it had read to, or from `from` where
    /// that is further, and whether every one of them was read back. The
    /// consumer could write anything on this ring, so the walk stops at the
    /// first record that cannot be one, and what stands after it is lost.
    pub fn unread(&self, from: u64) -> (Vec<Vec<u8>>, bool) {
        let mut out = Vec::new();
        let read = self.map.u64_at(OFF_CONS).load(Ordering::Acquire);
        let mut at = read.max(from);
        if read < self.seen_tail
            || at > self.head
            || self.head - at > self.cap
            || !at.is_multiple_of(4)
        {
            return (out, false);
        }
        while at < self.head {
            let pos = at % self.cap;
            let to_end = self.cap - pos;
            // SAFETY: `pos + 4 <= cap`: `pos` is a multiple of 4 below the
            // capacity; read once, as a value.
            let len = u32::from_le(unsafe {
                core::ptr::read_volatile(self.map.data().add(pos as usize).cast::<u32>())
            });
            let need = if len == PAD {
                to_end
            } else {
                footprint(len as usize) as u64
            };
            if (len != PAD && len > self.max) || need > to_end || need > self.head - at {
                return (out, false);
            }
            if len != PAD {
                let mut rec = vec![0u8; len as usize];
                // SAFETY: `pos + 4 + len <= cap` (`need <= to_end`), into a
                // buffer of that length.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.map.data().add(pos as usize + 4),
                        rec.as_mut_ptr(),
                        rec.len(),
                    );
                }
                out.push(rec);
            }
            at += need;
        }
        (out, true)
    }

    /// Whether the consumer is asleep on the doorbell, clearing the flag:
    /// the producer rings once per sleep, however many records it commits.
    pub fn take_waiting(&self) -> bool {
        fence(Ordering::SeqCst);
        self.map.u32_at(OFF_WAIT).swap(0, Ordering::SeqCst) != 0
    }

    /// Mark this side asleep until the consumer frees room: it rings once
    /// it releases a record. The caller tries its commit once more after
    /// this and before it sleeps.
    pub fn set_room_waiting(&self) {
        self.map.u32_at(OFF_ROOM).store(1, Ordering::SeqCst);
        fence(Ordering::SeqCst);
    }

    /// Mark this side awake.
    pub fn clear_room_waiting(&self) {
        self.map.u32_at(OFF_ROOM).store(0, Ordering::SeqCst);
    }

    /// How far this ring is committed, as its producer index counts.
    pub fn committed(&self) -> u64 {
        self.head
    }

    /// Ask the consumer's side to say how far the lane's own consumer has
    /// read this ring ([`Producer::reading`]), or no longer to. Whether that
    /// is news to it.
    pub fn ask_read(&self, asked: bool) -> bool {
        let word = self.map.u32_at(OFF_ASKED);
        let news = word.load(Ordering::Relaxed) != u32::from(asked);
        if news {
            word.store(u32::from(asked), Ordering::SeqCst);
        }
        news
    }

    /// How far the lane's own consumer has read this ring, and the DOWN ring
    /// position every command it had written by then is before. `None` until
    /// it is said, and for a position nothing was committed at.
    pub fn reading(&self) -> Option<(u64, u64)> {
        let read = self.map.u64_at(OFF_READ).load(Ordering::Acquire);
        let read = read.checked_sub(1).filter(|&r| r <= self.head)?;
        Some((read, self.map.u64_at(OFF_BEHIND).load(Ordering::Acquire)))
    }

    /// Whether everything committed has been released by the consumer.
    pub fn drained(&self) -> bool {
        self.map.u64_at(OFF_CONS).load(Ordering::Acquire) == self.head
    }

    /// What this ring can take now, to plan commits against before making
    /// them. The consumer only frees room, so every record the view says
    /// fits, committed in the same order, is taken. A hostile consumer
    /// index reads as a full ring (the commit then says why).
    pub fn view(&self) -> View {
        let tail = self.map.u64_at(OFF_CONS).load(Ordering::Acquire);
        let tail = if tail < self.seen_tail || tail > self.head {
            self.head.saturating_sub(self.cap)
        } else {
            tail
        };
        View {
            cap: self.cap,
            max: self.max,
            head: self.head,
            tail,
            kept: self.kept,
        }
    }
}

/// A producer's plan of commits ([`Producer::view`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct View {
    cap: u64,
    max: u32,
    head: u64,
    tail: u64,
    kept: u64,
}

impl View {
    /// A view of a ring that takes nothing.
    pub const NONE: View = View {
        cap: 0,
        max: 0,
        head: 0,
        tail: 0,
        kept: 0,
    };

    /// The producer index once everything planned is committed.
    pub fn at(&self) -> u64 {
        self.head
    }

    /// Whether a record of `len` bytes fits after what was planned; when it
    /// does it is planned, as [`Producer::push`] would place it.
    pub fn fits(&mut self, len: usize) -> bool {
        self.fits_both(None, Some(len))
    }

    /// Whether a note of `note` bytes and an event of `rec` bytes fit
    /// together after what was planned, either absent as it may be; when
    /// they do they are planned, as [`Producer::commit`] would place them.
    pub fn fits_both(&mut self, note: Option<usize>, rec: Option<usize>) -> bool {
        if self.cap == 0
            || rec.is_some_and(|len| len > self.max as usize)
            || note.is_some_and(|len| len > note::MAX)
        {
            return false;
        }
        let mut head = self.head;
        for len in [note, rec].into_iter().flatten() {
            let need = footprint(len) as u64;
            head += pad_before(self.cap, head, need) + need;
        }
        if head - self.tail + self.kept > self.cap {
            return false;
        }
        self.head = head;
        true
    }

    /// Bytes of records of up to `frame` bytes each that fit after what was
    /// planned, counting each record's length word and padding and one
    /// wrap: a lower bound, never more than [`View::fits`] takes.
    pub fn room(&self, frame: usize) -> usize {
        if self.cap == 0 {
            return 0;
        }
        let free = self.cap - (self.head - self.tail);
        free.saturating_sub(footprint(frame) as u64 + self.kept) as usize
    }

    /// The longest record that fits after what was planned: [`View::fits`]
    /// takes it and every shorter one, and none longer. 0 when not a byte
    /// fits.
    pub fn longest(&self) -> usize {
        if self.cap == 0 {
            return 0;
        }
        let free = self.cap.saturating_sub(self.head - self.tail + self.kept);
        // It lands before the end of the data area, or at its start once a
        // pad has taken what is left before the end.
        let to_end = self.cap - self.head % self.cap;
        let most = free.min(to_end).max(free.saturating_sub(to_end));
        // Less its length word, and the bytes that pad it to 4.
        let len = (most as usize & !3).saturating_sub(footprint(0));
        len.min(self.max as usize)
    }
}

/// The consuming half of a ring.
pub struct Consumer {
    map: Mapping,
    cap: u64,
    max: u32,
    tail: u64,
    seen_head: u64,
    /// Past the record last peeked at, until it is released.
    peeked: u64,
}

/// What a dynamic lane's UP ring held next ([`Consumer::pop_noted`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Popped {
    /// An event, of this length.
    Record(usize),
    /// A note, of this length.
    Note(usize),
}

/// Why a record was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pop {
    /// The caller's buffer is shorter than the channel's maximum.
    Short,
    /// The producer's index or a record's length is not one a producer
    /// could have written.
    Hostile,
}

impl Consumer {
    /// Make a ring for a channel of `max_record` this side consumes from,
    /// of the least capacity; the descriptor goes to the producer.
    pub fn create(max_record: u32) -> Result<(Consumer, OwnedFd), RingError> {
        Consumer::with_capacity(max_record, 0)
    }

    /// As [`Consumer::create`], holding `want` bytes ([`capacity_with`]).
    pub fn with_capacity(max_record: u32, want: usize) -> Result<(Consumer, OwnedFd), RingError> {
        let (fd, map, cap) = create(max_record, want)?;
        Ok((Consumer::over(map, cap, max_record), fd))
    }

    /// Consume from a ring the producer made.
    pub fn attach(fd: &OwnedFd, max_record: u32) -> Result<Consumer, RingError> {
        let (map, cap) = attach(fd, max_record)?;
        let c = Consumer::over(map, cap, max_record);
        // The producer may already have committed records (it made the
        // ring and may write as soon as it is handed over); nothing can
        // have released any.
        if c.map.u64_at(OFF_CONS).load(Ordering::Acquire) != 0 {
            return Err(RingError::Shape);
        }
        Ok(c)
    }

    fn over(map: Mapping, cap: u64, max: u32) -> Consumer {
        Consumer {
            map,
            cap,
            max,
            tail: 0,
            seen_head: 0,
            peeked: 0,
        }
    }

    /// The channel's largest record.
    pub fn max_record(&self) -> u32 {
        self.max
    }

    fn head(&mut self) -> Result<u64, Pop> {
        let head = self.map.u64_at(OFF_PROD).load(Ordering::Acquire);
        if head < self.seen_head || head < self.tail || head - self.tail > self.cap {
            return Err(Pop::Hostile);
        }
        self.seen_head = head;
        Ok(head)
    }

    /// Whether a record is waiting.
    pub fn ready(&mut self) -> Result<bool, Pop> {
        Ok(self.head()? != self.tail)
    }

    /// Take the next record into `out` (at least the channel's maximum
    /// long): its length, or `None` when the ring is empty.
    pub fn pop(&mut self, out: &mut [u8]) -> Result<Option<usize>, Pop> {
        let next = self.peek(out)?;
        if next.is_some() {
            self.release();
        }
        Ok(next)
    }

    /// Copy the next record into `out` as [`Consumer::pop`] does and leave it
    /// on the ring, whose producer sees it unread until it is released.
    pub fn peek(&mut self, out: &mut [u8]) -> Result<Option<usize>, Pop> {
        if out.len() < self.max as usize {
            return Err(Pop::Short);
        }
        match self.next()? {
            None => Ok(None),
            Some((len, at)) => {
                if len > self.max {
                    return Err(Pop::Hostile);
                }
                self.copy(len as usize, at, out)?;
                Ok(Some(len as usize))
            }
        }
    }

    /// Release the record last peeked at.
    pub fn release(&mut self) {
        self.tail = self.peeked;
        self.map
            .u64_at(OFF_CONS)
            .store(self.tail, Ordering::Release);
    }

    /// How far this ring is read, as its consumer index counts: with
    /// `peeked`, as it will be once the record last peeked at is released.
    pub fn read_to(&self, peeked: bool) -> u64 {
        if peeked {
            self.peeked
        } else {
            self.tail
        }
    }

    /// Whether the producer waits to hear how far the lane's own consumer
    /// has read ([`Consumer::say_read`]).
    pub fn read_asked(&self) -> bool {
        self.map.u32_at(OFF_ASKED).load(Ordering::SeqCst) != 0
    }

    /// Say that the lane's own consumer has read this ring up to `read`, and
    /// that every command it had written by then is on the DOWN ring before
    /// `behind`.
    pub fn say_read(&self, read: u64, behind: u64) {
        self.map.u64_at(OFF_BEHIND).store(behind, Ordering::Release);
        self.map.u64_at(OFF_READ).store(read + 1, Ordering::Release);
    }

    /// Take the next event into `out`, or the next note into `note`: a
    /// dynamic lane's UP ring carries both.
    pub fn pop_noted(
        &mut self,
        out: &mut [u8],
        note: &mut [u8; note::MAX],
    ) -> Result<Option<Popped>, Pop> {
        if out.len() < self.max as usize {
            return Err(Pop::Short);
        }
        let Some((len, at)) = self.next()? else {
            return Ok(None);
        };
        let popped = if len & NOTE == 0 {
            if len > self.max {
                return Err(Pop::Hostile);
            }
            self.copy(len as usize, at, out)?;
            Popped::Record(len as usize)
        } else {
            let len = (len & !NOTE) as usize;
            if len > note::MAX {
                return Err(Pop::Hostile);
            }
            self.copy(len, at, note)?;
            Popped::Note(len)
        };
        self.release();
        Ok(Some(popped))
    }

    /// The length word of the next record, read once, and where in the data
    /// area it stands; `None` when the ring is empty. What the word says is
    /// the producer's word alone.
    fn next(&mut self) -> Result<Option<(u32, u64)>, Pop> {
        let head = self.head()?;
        loop {
            if self.tail == head {
                return Ok(None);
            }
            let pos = self.tail % self.cap;
            let to_end = self.cap - pos;
            let avail = head - self.tail;
            if avail < 4 {
                return Err(Pop::Hostile);
            }
            // SAFETY: `pos + 4 <= cap` (positions are multiples of 4 below
            // the capacity); read once, as a value.
            let len = u32::from_le(unsafe {
                core::ptr::read_volatile(self.map.data().add(pos as usize).cast::<u32>())
            });
            if len != PAD {
                return Ok(Some((len, pos)));
            }
            if to_end > avail {
                return Err(Pop::Hostile);
            }
            self.tail += to_end;
        }
    }

    /// Copy the `len` bytes of the record at `pos` to `out`, which they fit,
    /// once they are found to lie whole inside what was committed; the record
    /// is then the one peeked at.
    fn copy(&mut self, len: usize, pos: u64, out: &mut [u8]) -> Result<(), Pop> {
        let need = footprint(len) as u64;
        if need > self.cap - pos || need > self.seen_head - self.tail {
            return Err(Pop::Hostile);
        }
        let out = &mut out[..len];
        // SAFETY: `pos + 4 + len <= cap`, checked, into a buffer of `len`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.map.data().add(pos as usize + 4),
                out.as_mut_ptr(),
                len,
            );
        }
        self.peeked = self.tail + need;
        Ok(())
    }

    /// Whether the producer is asleep waiting for room, clearing the flag:
    /// the consumer rings once per sleep, however many records it releases.
    pub fn take_room_waiting(&self) -> bool {
        fence(Ordering::SeqCst);
        self.map.u32_at(OFF_ROOM).swap(0, Ordering::SeqCst) != 0
    }

    /// Mark this side asleep on the doorbell. The caller looks at the ring
    /// once more after this and before it sleeps.
    pub fn set_waiting(&self) {
        self.map.u32_at(OFF_WAIT).store(1, Ordering::SeqCst);
        fence(Ordering::SeqCst);
    }

    /// Mark this side awake.
    pub fn clear_waiting(&self) {
        self.map.u32_at(OFF_WAIT).store(0, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This binding's additions to the contract's ring, locked: a change
    /// here is a change the runtime and every provider must make together.
    #[test]
    fn the_bindings_ring_additions_are_locked() {
        assert_eq!(OFF_ROOM, 36);
        assert_eq!((OFF_READ, OFF_BEHIND, OFF_ASKED), (40, 48, 56));
        assert_eq!(CAPACITY_MAX, 16 << 20);
        assert_eq!(capacity_with(1000, 0), 2008);
        assert_eq!(capacity_with(1000, 65_533), 65_536);
        assert_eq!(capacity_with(1000, usize::MAX), 16 << 20);
        assert_eq!(capacity_with(16 << 20, 0), 2 * ((16 << 20) + 4));
        assert!(capacity_ok(1000, 2008) && capacity_ok(1000, 16 << 20));
        assert!(!capacity_ok(1000, 2004));
        assert!(!capacity_ok(1000, 4098));
        assert!(!capacity_ok(1000, (16 << 20) + 4));
    }

    #[test]
    fn ready_follows_the_contracts_last_kind() {
        assert_eq!(crate::control::READY, 17);
        assert_eq!(crate::control::READY, fluxor_contracts::host_lane::EXIT + 1);
    }
}
