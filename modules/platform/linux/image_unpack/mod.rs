//! image_unpack — an image's cached layers unpacked into a workload root.
//!
//! A request names a tree and its layers by SHA-256 digest
//! (`contracts::storage::image_unpack`). Every layer's cached blob is read
//! through `fs` (`<blobs>/<hex>`) and hashed before anything is written: a
//! blob missing or not its digest is the cache's fault (`CACHE_BAD`). Then a
//! `host_tree` build is begun and each layer, in order, is streamed
//! through gzip (or read as plain tar) and the tar reader, each entry
//! becoming one `ENTRY` (a file's bytes `WRITE`s of the decoded window), an
//! OCI whiteout (`.wh.<name>`) a `WHITEOUT`, an opaque marker
//! (`.wh..wh..opq`) an `OPAQUE`, and the layer's end a `LAYER`. The blob is
//! hashed again as it is read; a mismatch outranks every other verdict.
//! The mount points a workload root needs are made where the image has
//! none, and the build is committed. Nothing is buffered beyond two 32 KiB
//! windows; at most `budget` provider calls are made per step, and a call
//! not yet answered is asked again unchanged on a later step.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use abi::contracts::storage::fs as fsop;
use abi::contracts::storage::image_unpack as iu;
use abi::kernel_abi::answer;
use abi::platform::linux::host_tree::{self as st, entry};
use fluxor_sdk::archive::gzip::Gzip;
use fluxor_sdk::archive::tar::{self, Event, Kind, PathError, Reader};
use fluxor_sdk::crypto::sha256::Sha256;
use iu::verdict::{self as vd, reason, Verdict};

/// Each of the two windows: blob bytes read, and bytes decoded.
const BUF: usize = 32 * 1024;
/// The longest blob directory.
const BLOBS_MAX: usize = 160;
const BLOBS_TOO_LONG: u8 = u8::MAX;
/// The longest path `fs` takes.
const FS_PATH_MAX: usize = 255;
/// The longest entry name the tar reader holds.
const NAME: usize = st::PATH_MAX;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Phase {
    Idle = 0,
    /// Hashing every layer before anything is written.
    Verify,
    Begin,
    Extract,
    /// The workload root's mount points.
    Mounts,
    Commit,
    /// A layer refused on its content: the rest of it is hashed, because a
    /// blob that changed is the cache's fault, not the image's.
    Drain,
    Remove,
    /// Release what is held, then answer.
    Close,
    Reply,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Op {
    None = 0,
    Begin,
    Entry,
    Write,
    Whiteout,
    Opaque,
    Layer,
    Commit,
    Remove,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Format {
    Unknown = 0,
    Gzip,
    Tar,
}

/// The mount points every root has: made where the image has nothing.
const MOUNTS: usize = 5;

fn mount_point(i: usize) -> (&'static [u8], u16) {
    match i {
        0 => (b"dev", 0o755),
        1 => (b"proc", 0o755),
        2 => (b"sys", 0o755),
        3 => (b"run", 0o755),
        _ => (b"tmp", 0o1777),
    }
}

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    requests: i32,
    verdicts: i32,

    blobs: [u8; BLOBS_MAX],
    blobs_len: u8,
    max_layers: u32,
    max_entries: u32,
    max_expanded_mib: u32,
    budget: u32,

    // The request in hand.
    cid: u32,
    name: [u8; iu::NAME_MAX],
    name_len: u8,
    digests: [[u8; 32]; iu::LAYERS_MAX],
    nlayers: u8,

    phase: Phase,
    layer: u8,
    blob: i32,
    tree: i32,
    sha: Sha256,
    in_pos: u32,
    in_len: u32,
    in_eof: bool,
    out_pos: u32,
    out_len: u32,
    format: Format,
    tar_end: bool,
    /// The tar entry being read is a file whose bytes go to the tree.
    in_file: bool,
    mount: u8,

    op: Op,
    rec_len: u32,
    w_start: u32,
    w_end: u32,

    entries: u32,
    expanded: u64,
    skipped: u32,
    verdict: Verdict,

    gz: Gzip,
    tar: Reader<NAME>,
    in_buf: [u8; BUF],
    out_buf: [u8; BUF],
    rec: [u8; entry::MAX],
    path: [u8; NAME],
    link: [u8; NAME],
    req: [u8; iu::REQ_MAX_PAYLOAD],
}

impl State {
    fn sys(&self) -> &SyscallTable {
        // SAFETY: set in `module_new` from the kernel's table, live for the
        // module's life.
        unsafe { &*self.syscalls }
    }

    fn call(&self, handle: i32, op: u32, arg: &mut [u8], data: &mut [u8]) -> i32 {
        let (ap, al) = if arg.is_empty() {
            (core::ptr::null_mut(), 0)
        } else {
            (arg.as_mut_ptr(), arg.len())
        };
        let (dp, dl) = if data.is_empty() {
            (core::ptr::null_mut(), 0)
        } else {
            (data.as_mut_ptr(), data.len())
        };
        // SAFETY: both spans are this module's own memory, live and
        // disjoint for the call.
        unsafe { (self.sys().provider_call)(handle, op, ap, al, dp, dl) }
    }

    fn close(&self, handle: i32) {
        if handle >= 0 {
            // SAFETY: a handle this module holds.
            unsafe { (self.sys().provider_close)(handle) };
        }
    }

    fn fail(&mut self, verdict: u8, why: u8, ans: i32) {
        self.verdict.verdict = verdict;
        self.verdict.reason = why;
        self.verdict.answer = ans;
        self.verdict.layer = self.layer;
        self.op = Op::None;
        self.phase = if self.phase == Phase::Extract
            && verdict == vd::REFUSED
            && self.blob >= 0
            && !self.in_eof
        {
            // What is in the window is hashed already.
            self.in_pos = self.in_len;
            Phase::Drain
        } else {
            Phase::Close
        };
    }
}

/// Whether `rc` is not an answer yet.
fn pending(rc: i32) -> bool {
    rc == answer::RETRY || rc == answer::IN_PROGRESS
}

/// A provider's refusal: the image's content (`REFUSED`) or the node
/// (`FAILED`).
fn provider_verdict(rc: i32) -> (u8, u8) {
    match rc {
        answer::TOO_BIG => (vd::REFUSED, reason::LIMIT_ENTRIES),
        answer::INVALID
        | answer::NOT_FOUND
        | answer::IS_DIRECTORY
        | answer::NOT_DIRECTORY
        | answer::EXISTS => (vd::REFUSED, reason::PATH),
        _ => (vd::FAILED, reason::PROVIDER),
    }
}

fn hex_digit(v: u8) -> u8 {
    if v < 10 {
        b'0' + v
    } else {
        b'a' + v - 10
    }
}

/// `<blobs>/<hex digest>` into `out`; its length.
fn blob_path(s: &State, layer: usize, out: &mut [u8; FS_PATH_MAX]) -> usize {
    let b = usize::from(s.blobs_len);
    out[..b].copy_from_slice(&s.blobs[..b]);
    let mut n = b;
    if n > 0 && out[n - 1] != b'/' {
        out[n] = b'/';
        n += 1;
    }
    for &byte in &s.digests[layer] {
        out[n] = hex_digit(byte >> 4);
        out[n + 1] = hex_digit(byte & 15);
        n += 2;
    }
    n
}

/// Open layer `layer`'s blob for a pass: `Ok(true)` opened, `Ok(false)` not
/// yet, `Err` the verdict.
fn open_blob(s: &mut State) -> Result<bool, (u8, u8, i32)> {
    let mut p = [0u8; FS_PATH_MAX];
    let n = blob_path(s, usize::from(s.layer), &mut p);
    let h = s.call(-1, fsop::OPEN, &mut p[..n], &mut []);
    if h == answer::RETRY {
        return Ok(false);
    }
    if h == answer::NOT_FOUND || h == answer::IS_DIRECTORY || h == answer::NOT_DIRECTORY {
        return Err((vd::CACHE_BAD, reason::MISSING, h));
    }
    if h < 0 {
        return Err((vd::FAILED, reason::READ, h));
    }
    s.blob = h;
    s.sha = Sha256::new();
    s.in_pos = 0;
    s.in_len = 0;
    s.in_eof = false;
    Ok(true)
}

/// Read more of the blob into the input window (appending), hashing it.
/// `Ok(n)` bytes read (0 at its end), `Err` the verdict; `RETRY` as
/// `Ok(None)`.
fn read_blob(s: &mut State) -> Result<Option<usize>, (u8, u8, i32)> {
    if s.in_pos == s.in_len {
        s.in_pos = 0;
        s.in_len = 0;
    }
    let at = s.in_len as usize;
    if at == BUF {
        return Ok(Some(0));
    }
    let blob = s.blob;
    let call = s.sys().provider_call;
    let rc = {
        let (ap, al) = (core::ptr::null_mut(), 0);
        let room = &mut s.in_buf[at..];
        // SAFETY: the window is this module's own memory, live for the call.
        unsafe { call(blob, fsop::READ, ap, al, room.as_mut_ptr(), room.len()) }
    };
    if rc == answer::RETRY {
        return Ok(None);
    }
    if rc == answer::IS_DIRECTORY {
        return Err((vd::CACHE_BAD, reason::MISSING, rc));
    }
    if rc < 0 {
        return Err((vd::FAILED, reason::READ, rc));
    }
    let n = (rc as usize).min(BUF - at);
    s.sha.update(&s.in_buf[at..at + n]);
    s.in_len += n as u32;
    if n == 0 {
        s.in_eof = true;
    }
    Ok(Some(n))
}

/// The blob's hash, at its end, against its digest.
fn digest_matches(s: &mut State) -> bool {
    let got = core::mem::take(&mut s.sha).finalize();
    got == s.digests[usize::from(s.layer)]
}

fn close_blob(s: &mut State) {
    s.close(s.blob);
    s.blob = -1;
}

/// Start extracting layer `layer`.
fn layer_starts(s: &mut State) {
    s.gz.reset();
    s.tar.reset();
    s.format = Format::Unknown;
    s.tar_end = false;
    s.in_file = false;
    s.out_pos = 0;
    s.out_len = 0;
}

/// Issue the call in hand. `Some(rc)` decided, `None` not yet.
fn issue(s: &mut State) -> Option<i32> {
    let tree_h = s.tree;
    let rc = match s.op {
        Op::None => return Some(0),
        Op::Begin | Op::Remove => {
            let n = usize::from(s.name_len);
            let mut name = [0u8; iu::NAME_MAX];
            name[..n].copy_from_slice(&s.name[..n]);
            let op = if s.op == Op::Begin {
                st::BEGIN
            } else {
                st::REMOVE
            };
            let rc = s.call(-1, op, &mut name[..n], &mut []);
            if rc == answer::BUSY {
                return None;
            }
            rc
        }
        Op::Entry | Op::Whiteout | Op::Opaque => {
            let op = match s.op {
                Op::Entry => st::ENTRY,
                Op::Whiteout => st::WHITEOUT,
                _ => st::OPAQUE,
            };
            let n = s.rec_len as usize;
            let (ap, al) = (core::ptr::null_mut(), 0);
            // An empty span is the root (an opaque root directory).
            let (dp, dl) = if n == 0 {
                (core::ptr::null_mut(), 0)
            } else {
                (s.rec.as_mut_ptr(), n)
            };
            // SAFETY: the record is this module's own memory, live for the
            // call.
            unsafe { (s.sys().provider_call)(tree_h, op, ap, al, dp, dl) }
        }
        Op::Write => {
            let (a, b) = (s.w_start as usize, s.w_end as usize);
            let (ap, al) = (core::ptr::null_mut(), 0);
            let call = s.sys().provider_call;
            let d = &mut s.out_buf[a..b];
            // SAFETY: the decoded window is this module's own memory.
            let rc = unsafe { call(tree_h, st::WRITE, ap, al, d.as_mut_ptr(), d.len()) };
            if rc > 0 {
                s.w_start += (rc as u32).min(s.w_end - s.w_start);
                if s.w_start < s.w_end {
                    return None;
                }
                s.op = Op::None;
                return Some(0);
            }
            rc
        }
        Op::Layer => s.call(tree_h, st::LAYER, &mut [], &mut []),
        Op::Commit => s.call(tree_h, st::COMMIT, &mut [], &mut []),
    };
    if pending(rc) {
        return None;
    }
    s.op = Op::None;
    Some(rc)
}

/// An entry's owner, group, mode, time and size.
#[derive(Clone, Copy)]
struct Attrs {
    mode: u16,
    uid: u32,
    gid: u32,
    mtime: i64,
    size: u64,
}

/// Queue an `ENTRY` of `kind` for `path[..pl]` (and `link[..ll]`).
fn queue_entry(
    s: &mut State,
    kind: u8,
    a: Attrs,
    pl: usize,
    ll: usize,
) -> Result<(), (u8, u8, i32)> {
    let e = entry::Entry {
        kind,
        mode: a.mode,
        uid: a.uid,
        gid: a.gid,
        mtime: a.mtime,
        size: a.size,
        path: &s.path[..pl],
        link: &s.link[..ll],
    };
    let n = e
        .encode(&mut s.rec)
        .ok_or((vd::REFUSED, reason::LIMIT_PATH, answer::TOO_BIG))?;
    s.rec_len = n as u32;
    s.op = Op::Entry;
    Ok(())
}

/// A tar entry's header is ready: what it becomes in the tree.
fn on_entry(s: &mut State) -> Result<(), (u8, u8, i32)> {
    s.entries = s.entries.saturating_add(1);
    if s.entries > s.max_entries {
        return Err((vd::REFUSED, reason::LIMIT_ENTRIES, 0));
    }
    let e = *s.tar.entry();
    let pl = match tar::clean_path(s.tar.path(), &mut s.path) {
        Ok(n) => n,
        Err(PathError::TooLong) => return Err((vd::REFUSED, reason::LIMIT_PATH, 0)),
        Err(_) => return Err((vd::REFUSED, reason::PATH, 0)),
    };
    s.in_file = false;
    // The last component, and the directory holding it.
    let base_at = s.path[..pl]
        .iter()
        .rposition(|&b| b == b'/')
        .map_or(0, |i| i + 1);
    let base_len = pl - base_at;
    if s.path[base_at..pl].starts_with(b".wh.") {
        let dir_len = base_at.saturating_sub(1);
        if &s.path[base_at..pl] == b".wh..wh..opq" {
            s.rec[..dir_len].copy_from_slice(&s.path[..dir_len]);
            s.rec_len = dir_len as u32;
            s.op = Op::Opaque;
            return Ok(());
        }
        if s.path[base_at..pl].starts_with(b".wh..wh.") {
            // Layer metadata of other tools (`.wh..wh.plnk`, `.wh..wh.aufs`).
            s.skipped = s.skipped.saturating_add(1);
            return Ok(());
        }
        // `<dir>/.wh.<name>` hides `<dir>/<name>`: the directory part (its
        // `/` kept), then the name without its prefix.
        s.rec[..base_at].copy_from_slice(&s.path[..base_at]);
        let nl = base_len - 4;
        s.rec[base_at..base_at + nl].copy_from_slice(&s.path[base_at + 4..pl]);
        s.rec_len = (base_at + nl) as u32;
        s.op = Op::Whiteout;
        return Ok(());
    }
    if e.user_id >= u64::from(st::ID_MAX) || e.group_id >= u64::from(st::ID_MAX) {
        return Err((vd::REFUSED, reason::IDS, 0));
    }
    let a = Attrs {
        mode: (e.mode & 0o7777) as u16,
        uid: e.user_id as u32,
        gid: e.group_id as u32,
        mtime: e.mtime.max(0),
        size: 0,
    };
    match e.kind {
        Kind::File => {
            queue_entry(s, entry::FILE, Attrs { size: e.size, ..a }, pl, 0)?;
            s.in_file = e.size > 0;
        }
        Kind::Dir => queue_entry(s, entry::DIR, a, pl, 0)?,
        Kind::Fifo => queue_entry(s, entry::FIFO, a, pl, 0)?,
        Kind::Symlink => {
            let t = s.tar.link();
            if t.is_empty() || t.len() > NAME {
                return Err((vd::REFUSED, reason::PATH, 0));
            }
            let ll = t.len();
            s.link[..ll].copy_from_slice(&s.tar.link()[..ll]);
            queue_entry(s, entry::SYMLINK, a, pl, ll)?;
        }
        Kind::Hardlink => {
            let ll = match tar::clean_path(s.tar.link(), &mut s.link) {
                Ok(0) | Err(PathError::Escape | PathError::Nul) => {
                    return Err((vd::REFUSED, reason::PATH, 0));
                }
                Ok(n) => n,
                Err(PathError::TooLong) => return Err((vd::REFUSED, reason::LIMIT_PATH, 0)),
            };
            queue_entry(s, entry::HARDLINK, a, pl, ll)?;
        }
        // The root is mounted without devices; the sandbox binds its own.
        Kind::Char | Kind::Block => s.skipped = s.skipped.saturating_add(1),
    }
    Ok(())
}

/// One unit of extraction work: `Ok(true)` when it made a call.
fn extract(s: &mut State) -> Result<bool, (u8, u8, i32)> {
    // Decoded bytes waiting: to the tar reader.
    if s.out_pos < s.out_len {
        let (a, b) = (s.out_pos as usize, s.out_len as usize);
        let base = s.out_buf.as_ptr() as usize;
        let (n, ev) = match s.tar.feed(&s.out_buf[a..b]) {
            Ok((n, Event::Need)) => (n, 0u8),
            Ok((n, Event::Entry)) => (n, 1),
            Ok((n, Event::End)) => (n, 3),
            Ok((n, Event::Data(d))) => {
                let start = d.as_ptr() as usize - base;
                s.w_start = start as u32;
                s.w_end = (start + d.len()) as u32;
                (n, 2)
            }
            Err(tar::Error::NameTooLong) => return Err((vd::REFUSED, reason::LIMIT_PATH, 0)),
            Err(tar::Error::Unsupported) => return Err((vd::REFUSED, reason::UNSUPPORTED, 0)),
            Err(_) => return Err((vd::REFUSED, reason::TAR, 0)),
        };
        s.out_pos += n as u32;
        match ev {
            1 => on_entry(s)?,
            2 if s.in_file => s.op = Op::Write,
            3 => s.tar_end = true,
            _ => {}
        }
        return Ok(false);
    }
    // Blob bytes waiting: decoded into the window.
    if s.in_pos < s.in_len {
        if s.format == Format::Unknown {
            let have = (s.in_len - s.in_pos) as usize;
            let head = &s.in_buf[s.in_pos as usize..s.in_len as usize];
            if Gzip::sniff(head) {
                s.format = Format::Gzip;
            } else if have >= tar::BLOCK && tar::is_header(head) {
                s.format = Format::Tar;
            } else if have >= tar::BLOCK || s.in_eof {
                return Err((vd::REFUSED, reason::FORMAT, 0));
            } else {
                return read_more(s);
            }
        }
        let (a, b) = (s.in_pos as usize, s.in_len as usize);
        let (used, made) = if s.format == Format::Gzip {
            match s.gz.decode(&s.in_buf[a..b], &mut s.out_buf) {
                Ok(p) => (p.consumed, p.produced),
                Err(_) => return Err((vd::REFUSED, reason::GZIP, 0)),
            }
        } else {
            let n = (b - a).min(BUF);
            s.out_buf[..n].copy_from_slice(&s.in_buf[a..a + n]);
            (n, n)
        };
        s.in_pos += used as u32;
        s.out_pos = 0;
        s.out_len = made as u32;
        s.expanded = s.expanded.saturating_add(made as u64);
        if s.expanded > u64::from(s.max_expanded_mib) << 20 {
            return Err((vd::REFUSED, reason::LIMIT_BYTES, 0));
        }
        if used == 0 && made == 0 {
            // The decoder wants more input than the window holds.
            return read_more(s);
        }
        return Ok(false);
    }
    if !s.in_eof {
        return read_more(s);
    }
    // The blob is read whole and every byte decoded.
    if s.format == Format::Gzip && s.gz.finish().is_err() {
        return Err((vd::REFUSED, reason::GZIP, 0));
    }
    if s.format == Format::Unknown {
        return Err((vd::REFUSED, reason::FORMAT, 0));
    }
    if !s.tar_end && s.tar.finish().is_err() {
        return Err((vd::REFUSED, reason::TAR, 0));
    }
    if !digest_matches(s) {
        return Err((vd::CACHE_BAD, reason::DIGEST, 0));
    }
    s.skipped = s.skipped.saturating_add(s.tar.skipped_keys());
    close_blob(s);
    s.op = Op::Layer;
    Ok(false)
}

fn read_more(s: &mut State) -> Result<bool, (u8, u8, i32)> {
    if s.in_pos > 0 && s.in_pos < s.in_len {
        // Keep the unread tail at the window's start.
        let (a, b) = (s.in_pos as usize, s.in_len as usize);
        s.in_buf.copy_within(a..b, 0);
        s.in_len = (b - a) as u32;
        s.in_pos = 0;
    }
    match read_blob(s)? {
        None => Err((0, 0, answer::RETRY)),
        Some(_) => Ok(true),
    }
}

/// The request waiting on `requests`, if any.
fn take_request(s: &mut State) -> bool {
    let (ty, len) = {
        let cap = s.req.len();
        let p = s.req.as_mut_ptr();
        // SAFETY: the request buffer is this module's own memory.
        unsafe { msg_read(&*s.syscalls, s.requests, p, cap) }
    };
    if ty == 0 && len == 0 {
        return false;
    }
    s.verdict = Verdict::default();
    s.entries = 0;
    s.expanded = 0;
    s.skipped = 0;
    s.layer = 0;
    s.op = Op::None;
    let n = usize::from(len).min(s.req.len());
    let bad = |s: &mut State| {
        s.verdict.verdict = vd::REFUSED;
        s.verdict.reason = reason::REQUEST;
        s.phase = Phase::Reply;
    };
    if n < 6 || (ty != iu::REQ_ASSEMBLE && ty != iu::REQ_REMOVE) {
        if n >= 4 {
            s.cid = u32::from_le_bytes([s.req[0], s.req[1], s.req[2], s.req[3]]);
            s.verdict.cid = s.cid;
        }
        bad(s);
        return true;
    }
    s.cid = u32::from_le_bytes([s.req[0], s.req[1], s.req[2], s.req[3]]);
    s.verdict.cid = s.cid;
    let nl = usize::from(s.req[4]);
    let name_ok = nl > 0
        && 5 + nl <= n
        && s.req[5] != b'.'
        && !s.req[5..5 + nl].iter().any(|&b| b == b'/' || b == 0);
    if !name_ok {
        bad(s);
        return true;
    }
    s.name[..nl].copy_from_slice(&s.req[5..5 + nl]);
    s.name_len = nl as u8;
    if ty == iu::REQ_REMOVE {
        if n != 5 + nl {
            bad(s);
            return true;
        }
        s.op = Op::Remove;
        s.phase = Phase::Remove;
        return true;
    }
    let at = 5 + nl;
    let count = usize::from(*s.req.get(at).unwrap_or(&0));
    if count == 0 || n != at + 1 + 32 * count {
        bad(s);
        return true;
    }
    if count > s.max_layers as usize || count > iu::LAYERS_MAX {
        s.verdict.verdict = vd::REFUSED;
        s.verdict.reason = reason::LIMIT_ENTRIES;
        s.phase = Phase::Reply;
        return true;
    }
    for i in 0..count {
        let from = at + 1 + 32 * i;
        let mut d = [0u8; 32];
        d.copy_from_slice(&s.req[from..from + 32]);
        s.digests[i] = d;
    }
    s.nlayers = count as u8;
    s.blob = -1;
    s.tree = -1;
    s.phase = Phase::Verify;
    true
}

fn append(out: &mut [u8], at: usize, b: &[u8]) -> usize {
    let n = b.len().min(out.len().saturating_sub(at));
    out[at..at + n].copy_from_slice(&b[..n]);
    at + n
}

fn append_dec(out: &mut [u8], at: usize, v: u64, neg: bool) -> usize {
    let mut t = [0u8; 21];
    let mut k = t.len();
    let mut v = v;
    loop {
        k -= 1;
        t[k] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    if neg {
        k -= 1;
        t[k] = b'-';
    }
    append(out, at, &t[k..])
}

/// One line per verdict.
fn log_verdict(s: &State) {
    let v = &s.verdict;
    let mut l = [0u8; 400];
    let mut n = append(&mut l, 0, b"[image_unpack] ");
    n = append(&mut l, n, &s.name[..usize::from(s.name_len)]);
    n = append(
        &mut l,
        n,
        match v.verdict {
            vd::READY => b" ready".as_slice(),
            vd::CACHE_BAD => b" cache_bad",
            vd::REFUSED => b" refused",
            _ => b" failed",
        },
    );
    n = append(&mut l, n, b" reason=");
    n = append_dec(&mut l, n, u64::from(v.reason), false);
    n = append(&mut l, n, b" layer=");
    n = append_dec(&mut l, n, u64::from(v.layer), false);
    n = append(&mut l, n, b" answer=");
    n = append_dec(&mut l, n, u64::from(v.answer.unsigned_abs()), v.answer < 0);
    n = append(&mut l, n, b" entries=");
    n = append_dec(&mut l, n, u64::from(v.entries), false);
    n = append(&mut l, n, b" expanded=");
    n = append_dec(&mut l, n, v.expanded, false);
    n = append(&mut l, n, b" skipped=");
    n = append_dec(&mut l, n, u64::from(v.skipped), false);
    let level = if v.verdict == vd::READY { 3 } else { 2 };
    // SAFETY: the line is live for the call.
    unsafe { dev_log(s.sys(), level, l.as_ptr(), n) };
}

/// One unit of work. `Ok(true)`: a call was made. `Err(())`: wait for a
/// later step.
fn work(s: &mut State) -> Result<bool, ()> {
    if s.op != Op::None {
        let before = s.op;
        let Some(rc) = issue(s) else {
            return Err(());
        };
        if rc < 0 {
            let (v, why) = provider_verdict(rc);
            s.fail(v, why, rc);
            return Ok(true);
        }
        match before {
            Op::Begin => {
                s.tree = rc;
                s.layer = 0;
                s.phase = Phase::Extract;
            }
            Op::Layer => {
                s.layer += 1;
                if s.layer < s.nlayers {
                    s.phase = Phase::Extract;
                } else {
                    s.phase = Phase::Mounts;
                    s.mount = 0;
                }
            }
            Op::Commit | Op::Remove => {
                s.verdict.verdict = vd::READY;
                s.phase = Phase::Close;
            }
            _ => {}
        }
        return Ok(true);
    }
    let r: Result<bool, (u8, u8, i32)> = match s.phase {
        Phase::Idle => {
            if take_request(s) {
                Ok(false)
            } else {
                return Err(());
            }
        }
        Phase::Verify => {
            if s.blob < 0 {
                match open_blob(s) {
                    Ok(true) => Ok(true),
                    Ok(false) => return Err(()),
                    Err(e) => Err(e),
                }
            } else {
                match read_blob(s) {
                    Ok(None) => return Err(()),
                    Ok(Some(n)) => {
                        s.in_pos = s.in_len;
                        if n == 0 {
                            if digest_matches(s) {
                                close_blob(s);
                                s.layer += 1;
                                if s.layer == s.nlayers {
                                    s.layer = 0;
                                    s.op = Op::Begin;
                                    s.phase = Phase::Begin;
                                }
                                Ok(true)
                            } else {
                                Err((vd::CACHE_BAD, reason::DIGEST, 0))
                            }
                        } else {
                            Ok(true)
                        }
                    }
                    Err(e) => Err(e),
                }
            }
        }
        Phase::Begin => Ok(false),
        Phase::Extract => {
            if s.blob < 0 {
                match open_blob(s) {
                    Ok(true) => {
                        layer_starts(s);
                        Ok(true)
                    }
                    Ok(false) => return Err(()),
                    Err(e) => Err(e),
                }
            } else {
                match extract(s) {
                    Err((0, 0, _)) => return Err(()),
                    other => other,
                }
            }
        }
        Phase::Mounts => {
            if usize::from(s.mount) == MOUNTS {
                s.op = Op::Commit;
                s.phase = Phase::Commit;
                Ok(false)
            } else {
                let (p, mode) = mount_point(usize::from(s.mount));
                s.path[..p.len()].copy_from_slice(p);
                s.mount += 1;
                let a = Attrs {
                    mode,
                    uid: 0,
                    gid: 0,
                    mtime: 0,
                    size: 0,
                };
                queue_entry(s, entry::DIR_KEEP, a, p.len(), 0).map(|()| false)
            }
        }
        Phase::Commit | Phase::Remove => Ok(false),
        Phase::Drain => match read_blob(s) {
            Ok(None) => return Err(()),
            Ok(Some(0)) => {
                if !digest_matches(s) {
                    s.verdict.verdict = vd::CACHE_BAD;
                    s.verdict.reason = reason::DIGEST;
                    s.verdict.answer = 0;
                }
                s.phase = Phase::Close;
                Ok(true)
            }
            Ok(Some(_)) => {
                s.in_pos = s.in_len;
                Ok(true)
            }
            Err(_) => {
                s.phase = Phase::Close;
                Ok(true)
            }
        },
        Phase::Close => {
            close_blob(s);
            s.close(s.tree);
            s.tree = -1;
            s.phase = Phase::Reply;
            Ok(false)
        }
        Phase::Reply => {
            s.verdict.cid = s.cid;
            s.verdict.entries = s.entries;
            s.verdict.expanded = s.expanded;
            s.verdict.skipped = s.skipped;
            let bytes = s.verdict.encode();
            // SAFETY: `bytes` live for the call.
            let rc = unsafe {
                msg_write(
                    &*s.syscalls,
                    s.verdicts,
                    iu::RESP_VERDICT,
                    bytes.as_ptr(),
                    bytes.len() as u16,
                )
            };
            if rc == answer::RETRY {
                return Err(());
            }
            log_verdict(s);
            s.phase = Phase::Idle;
            Ok(false)
        }
    };
    match r {
        Ok(called) => Ok(called),
        Err((v, why, ans)) => {
            s.fail(v, why, ans);
            Ok(true)
        }
    }
}

mod params_def {
    use super::{p_u32, State, BLOBS_MAX};

    fluxor_rt::define_params! {
        State;

        1, blobs, str, 0, max BLOBS_MAX
            => |s, d, len| { super::set_blobs(s, d, len); };

        2, max_layers, u32, 128
            => |s, d, len| { s.max_layers = p_u32(d, len, 0, 128); };

        3, max_entries, u32, 1000000
            => |s, d, len| { s.max_entries = p_u32(d, len, 0, 1_000_000); };

        4, max_expanded_mib, u32, 16384
            => |s, d, len| { s.max_expanded_mib = p_u32(d, len, 0, 16_384); };

        5, budget, u32, 16
            => |s, d, len| { s.budget = p_u32(d, len, 0, 16).max(1); };
    }
}

/// `blobs`. A value longer than [`BLOBS_MAX`] (less room for the digest
/// and the path bound of `fs`) is marked, and `module_new` refuses it.
fn set_blobs(s: &mut State, d: *const u8, len: usize) {
    if len + 1 + 64 > FS_PATH_MAX || len > BLOBS_MAX {
        s.blobs_len = BLOBS_TOO_LONG;
        return;
    }
    if d.is_null() || len == 0 {
        return;
    }
    // SAFETY: `d` names `len` bytes of the params blob.
    let v = unsafe { core::slice::from_raw_parts(d, len) };
    s.blobs[..len].copy_from_slice(v);
    s.blobs_len = len as u8;
}

// ── Exported PIC module interface ───────────────────────────────────────────

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_new")]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if syscalls.is_null() || state.is_null() || state_size < core::mem::size_of::<State>() {
        return answer::INVALID;
    }
    // SAFETY: the loader's block, sized for `State`, zeroed before use; the
    // zero value of every field is a valid one (each enum's first variant
    // is 0), and the decoders are reset in place, never built on the stack.
    let s = unsafe {
        core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
        &mut *state.cast::<State>()
    };
    s.syscalls = syscalls.cast::<SyscallTable>();
    s.requests = in_chan;
    s.verdicts = out_chan;
    s.blob = -1;
    s.tree = -1;
    s.gz.reset();
    s.tar.reset();
    // SAFETY: the params blob the loader hands, `params_len` bytes.
    unsafe {
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
    }
    if s.blobs_len == BLOBS_TOO_LONG || s.blobs_len == 0 {
        let why = b"[image_unpack] refusing to construct: `blobs` is empty or too long";
        // SAFETY: `why` is live for the call.
        unsafe { dev_log(s.sys(), 1, why.as_ptr(), why.len()) };
        return answer::INVALID;
    }
    0
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[cfg_attr(not(feature = "host-test"), link_section = ".text.module_step")]
pub unsafe extern "C" fn module_step(state: *mut u8) -> StepReturn {
    if state.is_null() {
        return StepReturn::error(answer::INVALID);
    }
    // SAFETY: this module's own state.
    let s = unsafe { &mut *state.cast::<State>() };
    let mut calls = 0u32;
    // Units that make no call are bounded too: each moves a decoded
    // window's worth of state forward.
    let mut units = 0u32;
    let mut waiting = false;
    while calls < s.budget && units < 2 * s.budget + 16 {
        units += 1;
        match work(s) {
            Ok(true) => calls += 1,
            Ok(false) => {}
            Err(()) => {
                waiting = true;
                break;
            }
        }
    }
    // A step that spent its budget left work for the next pass; one that
    // stopped to wait is woken by what it waits on (a request, room for a
    // verdict, a store that answered "not yet").
    if !waiting {
        // SAFETY: the kernel's table.
        unsafe { dev_wake_self(s.sys()) };
    }
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
