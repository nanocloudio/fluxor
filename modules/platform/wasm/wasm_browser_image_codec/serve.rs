//! The codec as an `exchange` provider: each request is one encoded image,
//! and its answer is that image decoded at its natural size, as one
//! `VideoRaster` record (`video_raster::MEDIA_TYPE`).
//!
//! ```text
//!   HEAD ──checked──▶ Collecting ──last body byte──▶ Decoding ──extent──▶ Answering
//!   (content-type,    (BODY → page job,              (page decodes)       (HEAD, then the
//!    accept, size)     CREDIT a window at a time)                          record in BODYs
//!                                                                          under credit)
//! ```
//!
//! A request is a CALL with verb 0, its body the encoded image and its
//! `content-type` the image's type; the target is not read. It is refused
//! before any body moves when the type is not one the page decodes
//! (REFUSED), when `accept` names no format this provider writes (REFUSED),
//! or when every job is taken (BUSY). A body past `max_bytes` is TOO_LARGE,
//! a picture past `max_pixels`, or with a side past 65 535, is TOO_LARGE, and bytes
//! the page cannot decode are FAILED. Refusals are raised (`flag::RAISED`)
//! and carry no body.
//!
//! The encoded bytes go to the page as they arrive, so no image is held in
//! wasm memory and many exchanges are collected and decoded at once, each
//! answered when its decode is done, in any order.

use abi::contracts::exchange::{
    self as ex, abort, flag, op, outcome, parse_request, ExchangeId, Plain, Record, ResponseHead,
    BODY_MAX, HDR, META_ACCEPT, RECORD_MAX,
};
use abi::contracts::video_raster::{self, accepted_format, Header, HEADER, MEDIA_TYPE};
use abi::SyscallTable;
use fluxor_abi as abi;

extern "C" {
    fn host_image_request_open() -> i32;
    fn host_image_request_push(handle: i32, ptr: *const u8, len: usize) -> i32;
    fn host_image_request_decode(
        handle: i32,
        type_ptr: *const u8,
        type_len: usize,
        format: u32,
        max_pixels: u32,
    ) -> i32;
    fn host_image_request_extent(handle: i32, out: *mut u8) -> i32;
    fn host_image_decode_recv(handle: i32, buf: *mut u8, len: usize) -> i32;
    fn host_image_decode_close(handle: i32) -> i32;
}

/// Exchanges collected and decoded at once.
pub const JOBS: usize = 8;
/// Request-body credit granted at a time: a JPEG of a few hundred KiB
/// crosses in a handful of windows without the requester waiting on each.
const WINDOW: u32 = 64 * 1024;
/// Records taken off `request_in` per step.
const RECORDS_PER_STEP: usize = 8;
/// Records written to `response_out` per step.
const ANSWERS_PER_STEP: usize = 8;
/// A CREDIT or a refusal.
const CTL_MAX: usize = HDR + ex::RESP_HEAD_FIXED + 4;

/// The formats written, most preferred first: the page decodes to RGBA, so
/// `rgba8` loses nothing.
const OFFERED: &[u8] = &[video_raster::FORMAT_RGBA8, video_raster::FORMAT_RGB565];

/// The types every browser `createImageBitmap` decodes. Another type is
/// REFUSED before its body moves, so a requester falls back at once rather
/// than after a transfer; a request naming no type is refused too, since
/// the page would have to sniff it.
const DECODES: &[&[u8]] = &[
    b"image/png",
    b"image/jpeg",
    b"image/gif",
    b"image/webp",
    b"image/bmp",
    b"image/avif",
];

/// The `content-type` value [`MEDIA_TYPE`] as one meta field.
const META_LEN: usize = ex::meta_field_len(ex::META_CONTENT_TYPE.len(), MEDIA_TYPE.len());

/// The longest image type a job keeps for the page (`image/avif` is 10).
const TYPE_MAX: usize = 16;

const J_FREE: u8 = 0;
const J_COLLECTING: u8 = 1;
const J_DECODING: u8 = 2;
const J_ANSWERING: u8 = 3;

#[derive(Clone, Copy)]
#[repr(C)]
struct Job {
    phase: u8,
    format: u8,
    /// The response HEAD is away; BODY records follow.
    head_sent: bool,
    ty_len: u8,
    /// The image's type, handed to the page with the bytes so its decoder
    /// never guesses.
    ty: [u8; TYPE_MAX],
    id: ExchangeId,
    handle: i32,
    /// Request-body bytes taken, inline ones included.
    received: u32,
    /// The request-body bytes that may have arrived once every credit
    /// granted is spent: the inline bytes plus the grants.
    allowed: u32,
    /// Response-body bytes the requester has granted, and those sent.
    resp_credit: u32,
    sent: u32,
    /// The answer's body length: the header and every pixel.
    total: u32,
    header: [u8; HEADER],
}

impl Job {
    const FREE: Job = Job {
        phase: J_FREE,
        format: 0,
        head_sent: false,
        ty_len: 0,
        ty: [0; TYPE_MAX],
        id: ExchangeId::NONE,
        handle: -1,
        received: 0,
        allowed: 0,
        resp_credit: 0,
        sent: 0,
        total: 0,
        header: [0; HEADER],
    };
}

/// Everything but the inbound record, so a record parsed from `Serve::rec`
/// can be acted on while it is borrowed.
#[repr(C)]
struct Book {
    response_out: i32,
    max_bytes: u32,
    max_pixels: u32,
    jobs: [Job; JOBS],
    /// The job `answer` looks at first, turning so every job is answered.
    cursor: usize,
    /// `out` holds a whole record for `out_id` waiting for `response_out`.
    out_len: u32,
    out_id: ExchangeId,
    /// `ctl` likewise, for `ctl_id`: a credit or a refusal, kept apart so it
    /// never waits behind a body.
    ctl_len: u32,
    ctl_id: ExchangeId,
    out: [u8; RECORD_MAX],
    ctl: [u8; CTL_MAX],
}

#[repr(C)]
pub struct Serve {
    request_in: i32,
    book: Book,
    rec: [u8; RECORD_MAX],
}

impl Serve {
    /// Set up for the exchange pair, `-1` where a port is not wired.
    pub fn init(&mut self, request_in: i32, response_out: i32, max_bytes: u32, max_pixels: u32) {
        self.request_in = request_in;
        let b = &mut self.book;
        b.response_out = response_out;
        b.max_bytes = max_bytes;
        b.max_pixels = max_pixels;
        b.jobs = [Job::FREE; JOBS];
        b.cursor = 0;
        b.out_len = 0;
        b.ctl_len = 0;
    }

    /// One step: take requests, then answer what is decoded.
    ///
    /// # Safety
    /// `sys` is the kernel's syscall table, and the host imports are this
    /// module's binding.
    pub unsafe fn step(&mut self, sys: &SyscallTable) {
        if self.request_in < 0 || self.book.response_out < 0 {
            return;
        }
        for _ in 0..RECORDS_PER_STEP {
            // Each record owes at most one control record, so `ctl` is
            // empty before each is read.
            if !self.book.flush_ctl(sys) {
                break;
            }
            let n = (sys.channel_read)(self.request_in, self.rec.as_mut_ptr(), RECORD_MAX);
            if n <= 0 {
                break;
            }
            self.book.take(&self.rec[..n as usize]);
        }
        self.book.answer(sys);
    }
}

impl Book {
    fn find(&self, id: &ExchangeId) -> Option<usize> {
        self.jobs
            .iter()
            .position(|j| j.phase != J_FREE && j.id == *id)
    }

    /// End job `at`: release the page's job, drop anything still held for
    /// it, free the slot.
    unsafe fn end(&mut self, at: usize) {
        let job = &mut self.jobs[at];
        if job.handle >= 0 {
            host_image_decode_close(job.handle);
        }
        let id = job.id;
        *job = Job::FREE;
        if self.ctl_len > 0 && self.ctl_id == id {
            self.ctl_len = 0;
        }
        if self.out_len > 0 && self.out_id == id {
            self.out_len = 0;
        }
    }

    unsafe fn flush_ctl(&mut self, sys: &SyscallTable) -> bool {
        if self.ctl_len > 0
            && (sys.channel_write)(self.response_out, self.ctl.as_ptr(), self.ctl_len as usize) > 0
        {
            self.ctl_len = 0;
        }
        self.ctl_len == 0
    }

    unsafe fn flush_out(&mut self, sys: &SyscallTable) -> bool {
        if self.out_len > 0
            && (sys.channel_write)(self.response_out, self.out.as_ptr(), self.out_len as usize) > 0
        {
            self.out_len = 0;
        }
        self.out_len == 0
    }

    fn hold_ctl(&mut self, id: ExchangeId, n: Option<usize>) {
        if let Some(n) = n {
            self.ctl_len = n as u32;
            self.ctl_id = id;
        }
    }

    fn refuse(&mut self, id: ExchangeId, why: u8) {
        let n = ex::write_refusal(&id, why, &mut self.ctl);
        self.hold_ctl(id, n);
    }

    /// End job `at` and refuse it with `why`.
    unsafe fn fail(&mut self, at: usize, why: u8) {
        let id = self.jobs[at].id;
        self.end(at);
        self.refuse(id, why);
    }

    /// Act on one request-direction record.
    unsafe fn take(&mut self, rec: &[u8]) {
        match parse_request::<Plain>(rec) {
            Ok(Record::Head(head)) => self.open(&head),
            Ok(Record::Body { id, flags, data }) => {
                if let Some(at) = self.find(&id) {
                    self.extend(at, flags, data);
                }
            }
            Ok(Record::Abort { id, .. }) => {
                if let Some(at) = self.find(&id) {
                    self.end(at);
                }
            }
            Ok(Record::Credit { id, bytes }) => {
                if let Some(at) = self.find(&id) {
                    let job = &mut self.jobs[at];
                    job.resp_credit = job.resp_credit.saturating_add(bytes);
                }
            }
            Ok(_) => {}
            // A HEAD that breaks a rule (an op, a verb) still names its
            // exchange and is owed an answer.
            Err(_) => {
                if ex::record_kind(rec) == Some(ex::kind::HEAD) {
                    if let Some(id) = ex::record_id(rec) {
                        self.refuse(id, outcome::REFUSED);
                    }
                }
            }
        }
    }

    unsafe fn open(&mut self, head: &ex::RequestHead<'_>) {
        // A repeat HEAD for an open exchange restarts it.
        if let Some(at) = self.find(&head.id) {
            self.end(at);
        }
        let ty = trim(
            head.content_type()
                .split(|&c| c == b';')
                .next()
                .unwrap_or(&[]),
        );
        let format = match ex::meta_get(head.meta, META_ACCEPT) {
            None => Some(OFFERED[0]),
            Some(accept) => accepted_format(accept, OFFERED),
        };
        let format = match format {
            Some(f)
                if head.op == op::CALL
                    && head.flags & flag::BROADCAST == 0
                    && DECODES.iter().any(|t| ty.eq_ignore_ascii_case(t)) =>
            {
                f
            }
            _ => {
                self.refuse(head.id, outcome::REFUSED);
                return;
            }
        };
        let Some(at) = self.jobs.iter().position(|j| j.phase == J_FREE) else {
            self.refuse(head.id, outcome::BUSY);
            return;
        };
        let handle = host_image_request_open();
        if handle < 0 {
            self.refuse(head.id, outcome::FAILED);
            return;
        }
        let job = &mut self.jobs[at];
        *job = Job::FREE;
        job.phase = J_COLLECTING;
        job.format = format;
        job.id = head.id;
        job.handle = handle;
        job.resp_credit = head.resp_credit;
        // A listed type is at most `TYPE_MAX`.
        job.ty_len = ty.len().min(TYPE_MAX) as u8;
        job.ty[..usize::from(job.ty_len)].copy_from_slice(&ty[..usize::from(job.ty_len)]);
        // The inline bytes come unasked.
        job.allowed = head.body.len() as u32;
        self.extend(at, head.flags, head.body);
    }

    /// Take body bytes for job `at`: to the page, then the decode once the
    /// body has ended, or the next window of credit.
    unsafe fn extend(&mut self, at: usize, flags: u8, data: &[u8]) {
        let job = self.jobs[at];
        if job.phase != J_COLLECTING {
            return;
        }
        let received = u64::from(job.received) + data.len() as u64;
        if received > u64::from(job.allowed) {
            // Bytes past the credit granted: the requester broke the flow
            // rule, and the exchange ends.
            let id = job.id;
            self.end(at);
            let n = ex::write_abort(&id, abort::CREDIT_OVERRUN, &mut self.ctl);
            self.hold_ctl(id, n);
            return;
        }
        if received > u64::from(self.max_bytes) {
            self.fail(at, outcome::TOO_LARGE);
            return;
        }
        if !data.is_empty() && host_image_request_push(job.handle, data.as_ptr(), data.len()) < 0 {
            self.fail(at, outcome::FAILED);
            return;
        }
        self.jobs[at].received = received as u32;
        if flags & flag::MORE == 0 {
            self.decode(at);
            return;
        }
        // The next window, granted up to one byte past `max_bytes`, so a body
        // that is too large is seen to be rather than left waiting for credit.
        let ceiling = self.max_bytes.saturating_add(1);
        let job = &mut self.jobs[at];
        let outstanding = job.allowed - job.received;
        if outstanding < WINDOW / 2 && job.allowed < ceiling {
            let grant = (WINDOW - outstanding).min(ceiling - job.allowed);
            job.allowed += grant;
            let id = job.id;
            let n = ex::write_credit(&id, grant, &mut self.ctl);
            self.hold_ctl(id, n);
        }
    }

    /// The body is whole: hand the page the decode.
    unsafe fn decode(&mut self, at: usize) {
        let job = &self.jobs[at];
        let r = host_image_request_decode(
            job.handle,
            job.ty.as_ptr(),
            usize::from(job.ty_len),
            u32::from(job.format),
            self.max_pixels,
        );
        if r < 0 {
            self.fail(at, outcome::FAILED);
            return;
        }
        self.jobs[at].phase = J_DECODING;
    }

    /// Answer decoded jobs a record at a time, turning through them.
    unsafe fn answer(&mut self, sys: &SyscallTable) {
        let mut written = 0;
        let mut idle = 0;
        while written < ANSWERS_PER_STEP && idle < JOBS {
            if !self.flush_ctl(sys) || !self.flush_out(sys) {
                return;
            }
            let at = self.cursor;
            self.cursor = (self.cursor + 1) % JOBS;
            if self.next_record(at) {
                written += 1;
                idle = 0;
            } else {
                idle += 1;
            }
        }
        if self.flush_ctl(sys) {
            self.flush_out(sys);
        }
    }

    /// Compose job `at`'s next record. False when it has none now.
    unsafe fn next_record(&mut self, at: usize) -> bool {
        match self.jobs[at].phase {
            J_DECODING => self.decoded(at),
            J_ANSWERING if !self.jobs[at].head_sent => self.head(at),
            J_ANSWERING => self.body(at),
            _ => false,
        }
    }

    /// Whether the decode is done: answer its HEAD, or refuse it.
    unsafe fn decoded(&mut self, at: usize) -> bool {
        let job = self.jobs[at];
        let mut extent = [0u8; 4];
        let r = host_image_request_extent(job.handle, extent.as_mut_ptr());
        if r == abi::answer::RETRY {
            return false;
        }
        if r < 0 {
            let why = if r == abi::answer::TOO_BIG {
                outcome::TOO_LARGE
            } else {
                outcome::FAILED
            };
            self.fail(at, why);
            return true;
        }
        let w = u16::from_le_bytes([extent[0], extent[1]]);
        let h = u16::from_le_bytes([extent[2], extent[3]]);
        let header = Header::whole(w, h, job.format);
        let total = header.record_len();
        match header.encode() {
            Ok(bytes) if total <= u64::from(u32::MAX) => {
                let job = &mut self.jobs[at];
                job.header = bytes;
                job.total = total as u32;
                job.phase = J_ANSWERING;
                self.head(at)
            }
            _ => {
                self.fail(at, outcome::FAILED);
                true
            }
        }
    }

    /// The answer's HEAD: OK, the body's type, the body to follow.
    fn head(&mut self, at: usize) -> bool {
        let id = self.jobs[at].id;
        let mut meta = [0u8; META_LEN];
        let mut w = ex::MetaWriter::new(&mut meta);
        w.put(ex::META_CONTENT_TYPE, MEDIA_TYPE.as_bytes());
        let Some(ml) = w.finish() else {
            return false;
        };
        let mut h = ResponseHead::answer(id, outcome::OK, &meta[..ml], &[]);
        h.flags = flag::MORE;
        let Some(n) = ex::write_response_head::<Plain>(&h, &mut self.out) else {
            return false;
        };
        self.out_len = n as u32;
        self.out_id = id;
        self.jobs[at].head_sent = true;
        true
    }

    /// The next BODY record, as far as the record and the credit reach: the
    /// header's bytes, then the page's pixels.
    unsafe fn body(&mut self, at: usize) -> bool {
        let job = self.jobs[at];
        let left = job.total - job.sent;
        let credit = job.resp_credit.saturating_sub(job.sent);
        let room = (BODY_MAX as u32).min(credit).min(left) as usize;
        if room == 0 {
            return false;
        }
        let mut filled = 0usize;
        while filled < room {
            let pos = job.sent as usize + filled;
            if pos < HEADER {
                let n = (HEADER - pos).min(room - filled);
                self.out[HDR + filled..HDR + filled + n].copy_from_slice(&job.header[pos..pos + n]);
                filled += n;
                continue;
            }
            let n = host_image_decode_recv(
                job.handle,
                self.out.as_mut_ptr().add(HDR + filled),
                room - filled,
            );
            if n <= 0 {
                // The page holds fewer pixels than the header promised: the
                // requester has part of an answer that is not whole.
                let id = job.id;
                self.end(at);
                if let Some(n) = ex::write_abort(&id, abort::FAILED, &mut self.out) {
                    self.out_len = n as u32;
                    self.out_id = id;
                }
                return true;
            }
            filled += n as usize;
        }
        let last = job.sent as usize + filled == job.total as usize;
        let flags = if last { 0 } else { flag::MORE };
        let Some(n) = ex::seal_body(&job.id, flags, filled, &mut self.out) else {
            return false;
        };
        if last {
            // The job is done once this record is held: free it first, since
            // ending a job drops what is held for it.
            self.end(at);
        } else {
            self.jobs[at].sent += filled as u32;
        }
        self.out_len = n as u32;
        self.out_id = job.id;
        true
    }
}

fn trim(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| !c.is_ascii_whitespace())
        .map_or(start, |e| e + 1);
    &b[start..end]
}
