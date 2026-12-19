//! The node's boot record: what this boot runs, what it left out, and what
//! ended the run before it.
//!
//! - **This boot**: the image (its epoch and payload digest) and the
//!   provisioning record (how many keys it holds).
//! - **Left out**: each module of the node's graph that boot left out, and
//!   why (`scheduler::splice`): a module that refuses to construct, whose
//!   provisioned param has no value, whose load does not complete or whose
//!   lane is refused, and every module the graph's wiring makes depend on
//!   one.
//! - **The last run's end**: the crash record a panic or a kernel fault
//!   leaves, in a block of RAM the startup code does not zero (`.uninit`),
//!   where a target links one ([`KEPT`]). It is checked by magic and CRC and
//!   taken once, at boot: read into this record and cleared, so it is
//!   reported for the boot after the crash and not again.
//!
//! [`report`] says all of it, at boot and again on each heartbeat
//! (`scheduler::maybe_emit_alive`): lines said before the network comes up
//! wait in the log ring, which drops its oldest when full, so the repeat is
//! what puts them on telemetry.

use crate::arch::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

// ── This boot ───────────────────────────────────────────────────────────────

/// 0 until [`set_image`].
static IMAGE_SET: AtomicU8 = AtomicU8::new(0);
static IMAGE_EPOCH: AtomicU64 = AtomicU64::new(0);
/// The first eight bytes of the image's payload digest, big-endian.
static IMAGE_DIGEST: AtomicU64 = AtomicU64::new(0);

/// The node image this kernel boots: its epoch and payload digest, as its
/// header states them.
pub fn set_image(epoch: u64, digest: &[u8; 32]) {
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest[..8]);
    IMAGE_EPOCH.store(epoch, Ordering::Relaxed);
    IMAGE_DIGEST.store(u64::from_be_bytes(head), Ordering::Relaxed);
    IMAGE_SET.store(1, Ordering::Release);
}

// ── Left out ────────────────────────────────────────────────────────────────

/// Modules of the node's graph the record names one by one; the count goes
/// on past it.
pub const LEFT_OUT_NAMED: usize = 16;

/// A module of the node's graph that boot left out.
#[derive(Clone, Copy)]
pub struct LeftOut {
    /// Its slot.
    pub slot: u16,
    /// Its type, by name hash.
    pub name_hash: u32,
    /// Why: the refusal's name.
    pub why: &'static str,
    /// The slot of the left-out module it depends on, when it was left out
    /// for that.
    pub behind: Option<u16>,
}

static mut LEFT_OUT: [Option<LeftOut>; LEFT_OUT_NAMED] = [None; LEFT_OUT_NAMED];
/// Modules left out, named or not.
static LEFT_OUT_COUNT: AtomicU32 = AtomicU32::new(0);

/// Forget the left-out modules of a previous build of the node's graph:
/// each build of it (boot, a rebuild after a reconfigure) starts the list
/// again.
pub fn clear_left_out() {
    // SAFETY: the node's graph is built on the scheduler thread alone; the
    // list is read by `report` on that thread.
    unsafe { *core::ptr::addr_of_mut!(LEFT_OUT) = [None; LEFT_OUT_NAMED] };
    LEFT_OUT_COUNT.store(0, Ordering::Relaxed);
}

/// Record `m` as left out of the node's graph.
pub fn left_out(m: LeftOut) {
    let n = LEFT_OUT_COUNT.fetch_add(1, Ordering::Relaxed) as usize;
    if n < LEFT_OUT_NAMED {
        // SAFETY: as `clear_left_out`.
        unsafe { (*core::ptr::addr_of_mut!(LEFT_OUT))[n] = Some(m) };
    }
}

/// How many modules boot left out of the node's graph.
pub fn left_out_count() -> usize {
    LEFT_OUT_COUNT.load(Ordering::Relaxed) as usize
}

/// The `i`-th module boot left out, among the first [`LEFT_OUT_NAMED`].
pub fn left_out_at(i: usize) -> Option<LeftOut> {
    // SAFETY: as `clear_left_out`.
    unsafe { (*core::ptr::addr_of!(LEFT_OUT)).get(i).copied().flatten() }
}

// ── The last run's end ──────────────────────────────────────────────────────

/// Whether this target keeps a crash record across a warm reset: every
/// target whose image the kernel links itself has a `.uninit` section the
/// startup code leaves as it was. A process host's run ends with its
/// process, and a wasm instance with its page: neither keeps one.
pub const KEPT: bool = cfg!(feature = "embedded-platform");

/// What ended a run.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Cause {
    /// The kernel panicked.
    Panic = 1,
    /// The kernel took a fault it cannot recover from.
    Fault = 2,
}

/// Bytes of the source path a crash record keeps: its tail.
pub const FILE_BYTES: usize = 40;

/// Not inside a module.
pub const NO_MODULE: u32 = u32::MAX;

/// What a run's end leaves for the next boot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct Crash {
    /// A [`Cause`], as its number.
    pub cause: u32,
    /// The core it happened on.
    pub core: u32,
    /// The module stepping when it happened, or [`NO_MODULE`].
    pub module: u32,
    /// The panic's source line; 0 for a fault.
    pub line: u32,
    /// The faulting instruction; 0 for a panic.
    pub pc: u64,
    /// The link register at the fault; 0 for a panic.
    pub lr: u64,
    /// The fault's syndrome: CFSR on Cortex-M, ESR on aarch64.
    pub status: u64,
    /// The fault's address: BFAR on Cortex-M, FAR on aarch64.
    pub address: u64,
    /// Milliseconds the run had been up.
    pub uptime_ms: u64,
    /// The tail of the panic's source path, zero padded.
    pub file: [u8; FILE_BYTES],
}

impl Crash {
    /// A record of `cause` on `core`, every other field empty.
    pub const fn new(cause: Cause, core: u32) -> Crash {
        Crash {
            cause: cause as u32,
            core,
            module: NO_MODULE,
            line: 0,
            pc: 0,
            lr: 0,
            status: 0,
            address: 0,
            uptime_ms: 0,
            file: [0; FILE_BYTES],
        }
    }

    /// The record with the panic's location: its line and its path's tail.
    pub fn at(mut self, file: &str, line: u32) -> Crash {
        self.set_at(file, line);
        self
    }

    /// Record the panic's location in place.
    pub fn set_at(&mut self, file: &str, line: u32) {
        let b = file.as_bytes();
        let tail = &b[b.len().saturating_sub(FILE_BYTES)..];
        self.file[..tail.len()].copy_from_slice(tail);
        self.line = line;
    }

    /// The record with the run's uptime, when the clock can be read.
    pub fn now(mut self) -> Crash {
        self.set_now();
        self
    }

    /// Record the run's uptime in place, when the clock can be read.
    pub fn set_now(&mut self) {
        if crate::kernel::sys::hal::is_initialised() {
            self.uptime_ms = crate::kernel::sys::hal::now_millis();
        }
    }

    fn cause_name(&self) -> &'static str {
        match self.cause {
            1 => "panic",
            2 => "fault",
            _ => "unknown",
        }
    }

    fn file_str(&self) -> &str {
        let end = self.file.iter().position(|&b| b == 0).unwrap_or(FILE_BYTES);
        core::str::from_utf8(&self.file[..end]).unwrap_or("?")
    }
}

/// `"FXCR"`: the marker of a crash record, written last.
pub const CRASH_MAGIC: u32 = 0x5243_5846;

/// A crash record as it lies in memory: the marker, the length of what
/// follows it, the record and the CRC-32 of the length and the record.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Stored {
    pub magic: u32,
    pub len: u32,
    pub crash: Crash,
    pub crc: u32,
    pub _pad: u32,
}

impl Stored {
    /// `crash` as it is stored.
    pub fn seal(crash: Crash) -> Stored {
        let mut s = Stored {
            magic: CRASH_MAGIC,
            len: core::mem::size_of::<Crash>() as u32,
            crash,
            crc: 0,
            _pad: 0,
        };
        s.crc = s.checksum();
        s
    }

    /// The record, when the marker, the length and the CRC all hold: what a
    /// boot reads in a block nothing it knows of wrote is anything else.
    pub fn open(&self) -> Option<Crash> {
        (self.magic == CRASH_MAGIC
            && self.len as usize == core::mem::size_of::<Crash>()
            && self.crc == self.checksum())
        .then_some(self.crash)
    }

    fn checksum(&self) -> u32 {
        let mut c = fluxor_contracts::checksum::Crc32::new();
        c.update(&self.len.to_le_bytes());
        // SAFETY: `Crash` is `repr(C)` of integers and bytes with no padding
        // (its fields are laid out at their natural alignment, in order), so
        // every byte of it is initialised.
        let bytes = unsafe {
            core::slice::from_raw_parts(
                (&raw const self.crash).cast::<u8>(),
                core::mem::size_of::<Crash>(),
            )
        };
        c.update(bytes);
        c.finish()
    }
}

const _: () = assert!(core::mem::size_of::<Crash>() == 4 * 4 + 5 * 8 + FILE_BYTES);

/// The block a crash record lies in, which the startup code does not zero.
#[cfg(feature = "embedded-platform")]
#[link_section = ".uninit.FLUXOR_CRASH_RECORD"]
static mut CRASH_BLOCK: core::mem::MaybeUninit<Stored> = core::mem::MaybeUninit::uninit();

/// Leave `crash` for the next boot. Safe from a panic or a fault handler: no
/// allocation, no lock, no formatting; the marker goes in last, so a write
/// cut short reads as no record. A no-op where the target keeps none.
pub fn write_crash(crash: Crash) {
    write_crash_with(|c| *c = crash);
}

/// Leave a crash record for the next boot, `fill` writing it in place in
/// the block, so a panic handler holds no copy of the record on its stack.
/// `fill` writes every field (start from [`Crash::new`]). The marker is
/// cleared before and set after, as [`write_crash`] does.
pub fn write_crash_with(fill: impl FnOnce(&mut Crash)) {
    #[cfg(feature = "embedded-platform")]
    {
        use crate::arch::atomic::{compiler_fence, Ordering};
        let block = (&raw mut CRASH_BLOCK).cast::<Stored>();
        // SAFETY: the block is this module's alone, sized and aligned for a
        // `Stored`; the marker is cleared before the body is written and set
        // after, so no reader sees a body half written under a marker. Every
        // byte of the body is written before it is read for the checksum.
        unsafe {
            core::ptr::write_volatile(&raw mut (*block).magic, 0);
            compiler_fence(Ordering::SeqCst);
            fill(&mut (*block).crash);
            (*block).len = core::mem::size_of::<Crash>() as u32;
            (*block).crc = (*block).checksum();
            (*block)._pad = 0;
            compiler_fence(Ordering::SeqCst);
            core::ptr::write_volatile(&raw mut (*block).magic, CRASH_MAGIC);
            #[cfg(target_arch = "aarch64")]
            clean_to_poc(block.cast::<u8>(), core::mem::size_of::<Stored>());
        }
    }
    #[cfg(not(feature = "embedded-platform"))]
    let _ = fill;
}

/// Write `len` bytes at `p` out of the data cache to memory: a reset
/// discards the cache, and with it a record still held there.
///
/// # Safety
/// `p..p + len` is mapped.
#[cfg(all(feature = "embedded-platform", target_arch = "aarch64"))]
unsafe fn clean_to_poc(p: *const u8, len: usize) {
    let ctr: u64;
    // SAFETY: CTR_EL0 is readable at EL1 and has no side effects.
    unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    // DminLine: log2 of the smallest data cache line, in words.
    let line = 4usize << ((ctr >> 16) & 0xF);
    let mut at = (p as usize) & !(line - 1);
    let end = p as usize + len;
    while at < end {
        // SAFETY: a clean by address of a mapped line (the caller's
        // contract); it writes nothing the program can observe.
        unsafe { core::arch::asm!("dc cvac, {}", in(reg) at, options(nostack)) };
        at += line;
    }
    // SAFETY: a barrier, ordering the cleans before what follows.
    unsafe { core::arch::asm!("dsb sy", options(nostack)) };
}

/// The last run's crash record, taken at boot.
static mut LAST: Option<Crash> = None;
/// 0 until [`take_crash`].
static TAKEN: AtomicU8 = AtomicU8::new(0);

/// Take the crash record the last run left: read it, if one holds, into
/// this record, and clear it. Once per boot, early, on the boot core.
pub fn take_crash() {
    let first = TAKEN.swap(1, Ordering::AcqRel) == 0;
    #[cfg(feature = "embedded-platform")]
    if first {
        let block = (&raw mut CRASH_BLOCK).cast::<Stored>();
        // SAFETY: the block is read whole (any bit pattern is a valid
        // `Stored`: integers and bytes) and its marker cleared, at boot on
        // core 0 before anything that could write it runs.
        let found = unsafe {
            let stored = core::ptr::read_volatile(block);
            core::ptr::write_volatile(&raw mut (*block).magic, 0);
            stored.open()
        };
        // SAFETY: written once, here, before `report` can read it.
        unsafe { *core::ptr::addr_of_mut!(LAST) = found };
    }
    #[cfg(not(feature = "embedded-platform"))]
    let _ = first;
}

/// The last run's crash record, when the boot took one.
pub fn last_crash() -> Option<Crash> {
    if TAKEN.load(Ordering::Acquire) == 0 {
        return None;
    }
    // SAFETY: written once by `take_crash` before `TAKEN` was set.
    unsafe { *core::ptr::addr_of!(LAST) }
}

// ── Report ──────────────────────────────────────────────────────────────────

/// Left-out modules each report names; the rest are counted.
const REPORT_NAMED: usize = 4;

/// Say the boot record: one `[boot] facts` line, a `[boot] last_run` line,
/// and one `[boot] left_out` line for each of the first few modules boot
/// left out.
pub fn report() {
    let keys = crate::kernel::boot::provision::record().map(|r| r.len());
    let left = left_out_count();
    match (IMAGE_SET.load(Ordering::Acquire) == 1, keys) {
        (true, Some(k)) => crate::info!(
            "[boot] facts image_epoch={} image_digest={:016x} provision_keys={k} \
             left_out={left}",
            IMAGE_EPOCH.load(Ordering::Relaxed),
            IMAGE_DIGEST.load(Ordering::Relaxed),
        ),
        (true, None) => crate::info!(
            "[boot] facts image_epoch={} image_digest={:016x} provision_keys=none \
             left_out={left}",
            IMAGE_EPOCH.load(Ordering::Relaxed),
            IMAGE_DIGEST.load(Ordering::Relaxed),
        ),
        (false, Some(k)) => {
            crate::info!("[boot] facts image=none provision_keys={k} left_out={left}")
        }
        (false, None) => {
            crate::info!("[boot] facts image=none provision_keys=none left_out={left}")
        }
    }
    match last_crash() {
        Some(c) if c.cause == Cause::Panic as u32 => crate::warn!(
            "[boot] last_run ended={} core={} at={}:{} up_ms={}",
            c.cause_name(),
            c.core,
            c.file_str(),
            c.line,
            c.uptime_ms,
        ),
        Some(c) => crate::warn!(
            "[boot] last_run ended={} core={} pc={:#x} lr={:#x} status={:#x} addr={:#x} mod={} \
             up_ms={}",
            c.cause_name(),
            c.core,
            c.pc,
            c.lr,
            c.status,
            c.address,
            c.module as i32,
            c.uptime_ms,
        ),
        None if KEPT => crate::info!("[boot] last_run ended=clean"),
        None => crate::info!("[boot] last_run ended=unrecorded"),
    }
    for i in 0..left.min(REPORT_NAMED) {
        let Some(m) = left_out_at(i) else {
            continue;
        };
        let name = type_name(m.name_hash);
        match m.behind {
            Some(b) => crate::warn!(
                "[boot] left_out slot={} type={name} why=\"{}\" behind={b}",
                m.slot,
                m.why
            ),
            None => crate::warn!(
                "[boot] left_out slot={} type={name} why=\"{}\"",
                m.slot,
                m.why
            ),
        }
    }
    if left > REPORT_NAMED {
        crate::warn!("[boot] left_out {} more", left - REPORT_NAMED);
    }
}

/// A module type's name as the loader's table holds it, or its name hash.
fn type_name(name_hash: u32) -> TypeName {
    // SAFETY: a read of the node's module table on the scheduler thread.
    let loader = unsafe { crate::kernel::exec::scheduler::static_loader() };
    match loader.find_by_name_hash(name_hash) {
        Ok(m) => TypeName::Named(m.image_name()),
        Err(_) => TypeName::Hash(name_hash),
    }
}

enum TypeName {
    Named(&'static str),
    Hash(u32),
}

impl core::fmt::Display for TypeName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TypeName::Named(n) => f.write_str(n),
            TypeName::Hash(h) => write!(f, "{h:#010x}"),
        }
    }
}
