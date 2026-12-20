//! Stateless TCP-SYN connection-rate filter.
//!
//! Sits between the NIC driver and the IP module on the RX path:
//!
//!   rp1_gem.frames_rx → conn_guard.frames_rx → ip.frames_rx
//!
//! Frames are length-prefixed `[len:u16 LE][frame...]` on both sides, matching
//! the convention used by ip ⇄ NIC drivers.
//!
//! For each frame, parses Ethernet + IP (v4, or v6 through its hop-by-hop,
//! routing and destination-options headers) + TCP just enough to identify
//! a pure SYN (SYN set, ACK clear). A SYN is admitted by two budgets, both
//! anchored at the first SYN of their window: an aggregate one over every
//! source (`rate_limit_total`, by default `rate_table_size ×
//! rate_limit_per_ip`), so a flood of forged sources meets a ceiling; and a
//! per-`(local-address, source)` one — more than `rate_limit_per_ip` SYNs
//! from the same remote at the same local address within `rate_window_ms`
//! are dropped. All non-TCP, non-SYN, and within-budget traffic passes
//! through unchanged.
//!
//! The rate table is a fixed-size table keyed by `(destination, source)`,
//! IPv4 addresses mapped so one table serves both families. The destination
//! (local) address is the per-workload owner axis: one local address maps
//! 1:1 to one owner, so partitioning the SYN budget by destination gives
//! each workload its own share without any owner_tag plumbing — a flood
//! aimed at one owned address cannot exhaust another owner's or the host's
//! budget. With a single local address the destination is invariant and
//! the key collapses to the source alone. A new pair takes a free slot or
//! one whose window has passed; while every slot is inside its window the
//! pair is judged by the aggregate budget alone and not recorded, so fresh
//! sources never clear a counter a live offender is running up.
//!
//! Params (TLV):
//!   tag 1: rate_table_size (u8, default 32, max 32; **0 disables the fuse
//!          entirely** — `admit_syn` short-circuits, every SYN is admitted)
//!   tag 2: rate_limit_per_ip (u8, default 16)
//!   tag 3: rate_window_ms (u16, default 1000)
//!   tag 4: rate_limit_total (u16, default 0: table size × per-pair limit)
//!
//! **The 16 SYN/s/IP default is sized for HOSTILE traffic.** A load probe or
//! benchmark is indistinguishable from a SYN flood by that measure, so a
//! measurement graph must widen it (or set `rate_table_size = 0`) explicitly.
//! Dropped SYNs are not visibly errors: the peer retransmits on the
//! common 1s/3s/7s backoff ladder, and that ladder then appears as the p90/p99 of
//! whatever is being measured. See `standards/rig.md` §6 and §7a.
//!
//! Diagnosing a suspected trip: `[guard] drop_syn` in the heartbeat is the
//! authoritative counter. Do NOT add a log line to `module_new` or to an
//! early `module_step`: it wedges this module — it stops stepping, frames
//! never reach `ip`, and the DUT boots unreachable in a way that reads as a
//! network fault. The frame buffer lives in `GuardState` rather than on the
//! stack precisely because `module_step`'s frame must stay tiny; new stack
//! buffers here are not free.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

mod params_def;

// ============================================================================
// Constants
// ============================================================================

const MAX_FRAME: usize = 1600;
pub const MAX_TABLE: usize = 32;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const IPPROTO_TCP: u8 = 6;
/// IPv6 extension headers walked to reach the transport header.
const IPV6_EXT_HOP: u8 = 0;
const IPV6_EXT_ROUTING: u8 = 43;
const IPV6_EXT_DEST: u8 = 60;
const IPV6_EXT_MAX: usize = 4;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_ACK: u8 = 0x10;

// ============================================================================
// Rate table entry
// ============================================================================

/// An address as the table keys it: IPv6, or IPv4 mapped (`::ffff:a.b.c.d`).
pub type Addr = [u8; 16];

/// `ip` as the table keys it.
pub const fn v4_mapped(ip: u32) -> Addr {
    let b = ip.to_be_bytes();
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, b[0], b[1], b[2], b[3],
    ]
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RateEntry {
    /// The remote source (`live` says whether the slot holds one).
    ip: Addr,
    /// Local (destination) address the SYN targeted — the per-workload owner
    /// axis. In v1 one local address maps 1:1
    /// to one owner (a workload can only be reached at its own address), so the
    /// destination IP on the wire IS the owner discriminator — conn_guard needs
    /// no owner_tag plumbing to partition by it. Keying on `(dst, ip)` gives
    /// each local address its own per-remote-IP SYN budget, so a flood aimed at
    /// one workload's address exhausts that workload's share, not the host's or
    /// a neighbour's. With a single local address `dst` is constant across
    /// all entries, so the partition structure, eviction and counters are
    /// exactly those of a source-only key.
    dst: Addr,
    last_ms: u32, // monotonic ms timestamp (truncated)
    /// SYNs seen from this `(dst, ip)` pair inside the current window.
    ///
    /// `u16`, NOT `u8`, deliberately. `rate_limit_per_ip` is a `u8`, so with a
    /// `u8` counter `count.saturating_add(1) <= limit` would be *always true*
    /// at `limit == 255` — the fuse would silently be a no-op at its own
    /// documented maximum. The wider counter makes 255 an ordinary limit that
    /// drops the 256th SYN.
    count: u16,
    live: u8,
    _pad: u8,
}

impl RateEntry {
    const fn empty() -> Self {
        Self {
            ip: [0; 16],
            dst: [0; 16],
            last_ms: 0,
            count: 0,
            live: 0,
            _pad: 0,
        }
    }
}

// ============================================================================
// State
// ============================================================================

#[repr(C)]
pub struct GuardState {
    syscalls: *const SyscallTable,
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,

    rate_table_size: u8,
    rate_limit_per_ip: u8,
    rate_window_ms: u16,
    /// SYNs admitted per window across every source (`rate_limit_total`;
    /// 0 derives `rate_table_size × rate_limit_per_ip`).
    rate_limit_total: u16,
    /// SYNs admitted in the aggregate window anchored at `total_ms`.
    total_count: u16,
    total_ms: u32,

    table: [RateEntry; MAX_TABLE],

    passed: u32,
    dropped_syn: u32,
    /// SYNs dropped by the aggregate budget alone.
    dropped_total: u32,
    dropped_full: u32,
    /// Clock (ms) of the last heartbeat line.
    beat_ms: u32,
    /// `passed + dropped_syn + dropped_full` at the last heartbeat line.
    beat_total: u32,

    /// Frame staging buffer (length-prefix + frame). Kept in state rather
    /// than on the stack so `module_step` has a tiny frame.
    frame_buf: [u8; 2 + MAX_FRAME],

    /// Heartbeat line buffer. In state for the same reason `frame_buf` is:
    /// a stack array in `module_step` wedges this module. Sized for the
    /// full field set at worst-case u32 widths.
    log_buf: [u8; 160],
}

// ============================================================================
// Frame classification
// ============================================================================

/// Returns `Some((source, destination))` if the frame is a pure TCP SYN
/// (SYN set, ACK clear), otherwise None. The destination is the local
/// address the SYN targeted — the per-owner partition axis. IPv4 addresses
/// come back mapped, so one table keys both families.
unsafe fn classify_syn(frame: *const u8, len: usize) -> Option<(Addr, Addr)> {
    if len < 14 + 20 {
        return None;
    }
    let at = |i: usize| -> u8 { *frame.add(i) };
    let et = (u16::from(at(12)) << 8) | u16::from(at(13));
    let (src, dst, tcp) = match et {
        ETHERTYPE_IPV4 => {
            let vihl = at(14);
            if (vihl >> 4) != 4 {
                return None;
            }
            let ihl_words = (vihl & 0x0F) as usize;
            if ihl_words < 5 || len < 14 + ihl_words * 4 + 20 {
                return None;
            }
            if at(14 + 9) != IPPROTO_TCP {
                return None;
            }
            let word = |o: usize| -> u32 {
                (u32::from(at(o)) << 24)
                    | (u32::from(at(o + 1)) << 16)
                    | (u32::from(at(o + 2)) << 8)
                    | u32::from(at(o + 3))
            };
            (
                v4_mapped(word(14 + 12)),
                v4_mapped(word(14 + 16)),
                14 + ihl_words * 4,
            )
        }
        ETHERTYPE_IPV6 => {
            if len < 14 + 40 + 20 || (at(14) >> 4) != 6 {
                return None;
            }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            let mut k = 0;
            while k < 16 {
                src[k] = at(14 + 8 + k);
                dst[k] = at(14 + 24 + k);
                k += 1;
            }
            // Walk the extension headers a SYN may carry; anything else
            // (a fragment, ESP, an unknown header) is not a SYN this fuse
            // judges.
            let mut next = at(14 + 6);
            let mut off = 14 + 40;
            let mut walked = 0;
            while next == IPV6_EXT_HOP || next == IPV6_EXT_ROUTING || next == IPV6_EXT_DEST {
                if walked == IPV6_EXT_MAX || len < off + 8 {
                    return None;
                }
                let ext_len = (usize::from(at(off + 1)) + 1) * 8;
                next = at(off);
                off += ext_len;
                walked += 1;
            }
            if next != IPPROTO_TCP || len < off + 20 {
                return None;
            }
            (src, dst, off)
        }
        _ => return None,
    };
    // Pure SYN = SYN set, ACK clear. SYN+ACK and other combinations belong
    // to a connection already in progress.
    let flags = at(tcp + 13);
    if (flags & TCP_FLAG_SYN) != 0 && (flags & TCP_FLAG_ACK) == 0 {
        Some((src, dst))
    } else {
        None
    }
}

// ============================================================================
// Rate table
// ============================================================================

/// Heartbeat period in ms.
const BEAT_MS: u32 = 5_000;

/// SYNs the aggregate budget admits per window.
fn total_limit(s: &GuardState) -> u16 {
    if s.rate_limit_total != 0 {
        s.rate_limit_total
    } else {
        u16::from(s.rate_table_size).saturating_mul(u16::from(s.rate_limit_per_ip))
    }
}

/// Decide whether a SYN from `src` targeting local address `dst` at
/// `now_ms` should be admitted. Updates the table in place. Returns true to
/// admit, false to drop.
///
/// Two budgets, both window-anchored at their first SYN. The aggregate one
/// (`total_limit`) is spent by every admitted SYN whatever its source, so
/// a flood of forged sources — each pair new, none ever over its own
/// share — still meets a ceiling. The per-pair one keys on `(dst, src)`:
/// the destination (local address) axis partitions the per-remote budget
/// per workload, so a flood aimed at one owned address burns that owner's
/// SYN share, not another owner's or the host's. With a single local
/// address `dst` is invariant, so the key collapses to `src` alone. A new
/// pair takes a free slot or one whose window has passed; while every slot
/// is inside its window the pair is judged by the aggregate budget alone
/// and not recorded, so a burst of fresh sources never resets a counter a
/// live offender is running up.
unsafe fn admit_syn(s: &mut GuardState, src: &Addr, dst: &Addr, now_ms: u32) -> bool {
    let table_size = s.rate_table_size as usize;
    if table_size == 0 {
        return true;
    }

    let limit = s.rate_limit_per_ip;
    let window = s.rate_window_ms as u32;

    if now_ms.wrapping_sub(s.total_ms) >= window {
        s.total_ms = now_ms;
        s.total_count = 0;
    }
    if s.total_count >= total_limit(s) {
        s.dropped_total = s.dropped_total.wrapping_add(1);
        return false;
    }

    let base = s.table.as_mut_ptr();

    // 1) An entry for this (dst, src) pair.
    let mut i = 0usize;
    while i < table_size {
        let e = base.add(i);
        if (*e).live != 0 && (*e).ip == *src && (*e).dst == *dst {
            let elapsed = now_ms.wrapping_sub((*e).last_ms);
            let admit = if elapsed >= window {
                // Window expired — reset counter for this pair.
                (*e).count = 1;
                (*e).last_ms = now_ms;
                true
            } else {
                let c = (*e).count.saturating_add(1);
                (*e).count = c;
                // `last_ms` is not moved inside the window — the window is
                // anchored at the first SYN of the burst.
                c <= u16::from(limit)
            };
            if admit {
                s.total_count = s.total_count.saturating_add(1);
            }
            return admit;
        }
        i += 1;
    }

    // 2) No entry: a free slot, else one whose window has passed. None of
    //    either: the pair is admitted on the aggregate budget alone.
    let mut victim = table_size;
    let mut i = 0usize;
    while i < table_size {
        let e = base.add(i);
        if (*e).live == 0 || now_ms.wrapping_sub((*e).last_ms) >= window {
            victim = i;
            break;
        }
        i += 1;
    }
    if victim < table_size {
        let e = base.add(victim);
        (*e).ip = *src;
        (*e).dst = *dst;
        (*e).last_ms = now_ms;
        (*e).count = 1;
        (*e).live = 1;
    }
    s.total_count = s.total_count.saturating_add(1);
    true
}

// ============================================================================
// Module ABI
// ============================================================================

fluxor_rt::module_facts! { state: GuardState, arena: 0 }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    _state_size: usize,
    syscalls: *const SyscallTable,
) -> i32 {
    // SAFETY: the loader guarantees `state` points at a live allocation of at
    // least `size_of::<GuardState>()`, aligned and exclusive to this module for
    // the duration of the call.
    let s = unsafe { &mut *(state as *mut GuardState) };
    s.syscalls = syscalls;
    s.in_chan = in_chan;
    s.out_chan = out_chan;
    s._ctrl_chan = ctrl_chan;

    let base = s.table.as_mut_ptr();
    let mut i = 0usize;
    while i < MAX_TABLE {
        // SAFETY: `i < MAX_TABLE` and `base` is the start of a `[RateEntry;
        // MAX_TABLE]` inside the state allocation, so the offset is in bounds.
        unsafe {
            *base.add(i) = RateEntry::empty();
        }
        i += 1;
    }

    s.passed = 0;
    s.dropped_syn = 0;
    s.dropped_full = 0;

    // SAFETY: `params` is the loader-supplied parameter blob, valid for
    // `params_len` bytes, and `parse_tlv` reads only within that bound.
    unsafe {
        // Use the generated `parse_tlv`, not a hand-rolled walk. The params
        // blob is `[0xFE][0x01][payload_len:u16 LE]` followed by the entries
        // and a `0xFF` end marker; `parse_tlv` starts at offset 4 and honours
        // that marker, and calls `set_defaults` itself.
        //
        // Starting the walk at offset 0 instead consumes that 4-byte header
        // as if it were entries, and every subsequent tag lands misaligned.
        // The damage is silent and PARTIAL, which is what makes it worth a
        // comment: walking `FE 01 0f 00 | 02 01 c8 | 03 02 64 00 | …` from 0
        // reads (tag=0xFE, len=1), then (tag=0x00, len=2), and only then
        // arrives at the real `03 02 64 00`. One parameter therefore applies
        // by coincidence while its neighbours are swallowed and keep their
        // defaults — a graph whose declared rate limits quietly are not the
        // limits in force, with nothing in the logs to say so.
        params_def::parse_tlv(s, params, params_len);
    }
    0
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut GuardState);
    let sys = &*s.syscalls;

    // `[guard] pass=...` heartbeat. `drop_full` non-zero ⇒ IP not draining;
    // `drop_syn` non-zero ⇒ the SYN-rate fuse is tripping. A tripping fuse
    // drops SYNs silently and the peer's retransmit ladder turns that into
    // downstream latency.
    //
    // The heartbeat stays one buffer and one `dev_log`: a second log buffer in
    // `module_step` wedges this module — frames stop reaching `ip` and the DUT
    // boots unreachable. The frame buffer lives in `GuardState` to keep this
    // stack frame tiny.
    // Every 5 s while the counts move: the period `ip`, `tls`, `http` and
    // `rp1_gem` emit on, so admission decisions land in the same window as
    // the byte counts they gate. An idle guard logs nothing and sleeps.
    let total = s
        .passed
        .wrapping_add(s.dropped_syn)
        .wrapping_add(s.dropped_full);
    let now = dev_millis(sys) as u32;
    let since = now.wrapping_sub(s.beat_ms);
    if total != s.beat_total && since < BEAT_MS {
        dev_wake_in(sys, (BEAT_MS - since).saturating_mul(1000));
    }
    if total != s.beat_total && since >= BEAT_MS {
        s.beat_ms = now;
        s.beat_total = total;
        let p = s.log_buf.as_mut_ptr();
        let prefix = b"[guard] pass=";
        core::ptr::copy_nonoverlapping(prefix.as_ptr(), p, prefix.len());
        let mut pos = prefix.len();
        pos += fmt_u32_dec(s.passed, p.add(pos));
        let f2 = b" drop_syn=";
        core::ptr::copy_nonoverlapping(f2.as_ptr(), p.add(pos), f2.len());
        pos += f2.len();
        pos += fmt_u32_dec(s.dropped_syn, p.add(pos));
        let f3 = b" drop_full=";
        core::ptr::copy_nonoverlapping(f3.as_ptr(), p.add(pos), f3.len());
        pos += f3.len();
        pos += fmt_u32_dec(s.dropped_full, p.add(pos));
        let f3b = b" drop_total=";
        core::ptr::copy_nonoverlapping(f3b.as_ptr(), p.add(pos), f3b.len());
        pos += f3b.len();
        pos += fmt_u32_dec(s.dropped_total, p.add(pos));
        // EFFECTIVE fuse config, and the clock the window is measured
        // against. Not decoration: a `drop_syn` that climbs on a benchmark
        // configured far below the fuse is only interpretable if you can see
        // whether the configured value actually reached the module and
        // whether `dev_millis` is advancing at all — a stalled clock makes
        // `elapsed >= window` permanently false, so the counter never resets
        // and the fuse trips at `limit` admissions regardless of rate.
        // These are three loads and three formats into the SAME buffer and
        // the SAME dev_log; adding a second buffer or a second log call here
        // wedges the module (see this file's step-frame note).
        let f4 = b" lim=";
        core::ptr::copy_nonoverlapping(f4.as_ptr(), p.add(pos), f4.len());
        pos += f4.len();
        pos += fmt_u32_dec(s.rate_limit_per_ip as u32, p.add(pos));
        let f5 = b" win=";
        core::ptr::copy_nonoverlapping(f5.as_ptr(), p.add(pos), f5.len());
        pos += f5.len();
        pos += fmt_u32_dec(s.rate_window_ms as u32, p.add(pos));
        let f6 = b" tsz=";
        core::ptr::copy_nonoverlapping(f6.as_ptr(), p.add(pos), f6.len());
        pos += f6.len();
        pos += fmt_u32_dec(s.rate_table_size as u32, p.add(pos));
        let f7 = b" ms=";
        core::ptr::copy_nonoverlapping(f7.as_ptr(), p.add(pos), f7.len());
        pos += f7.len();
        pos += fmt_u32_dec(dev_millis(sys) as u32, p.add(pos));
        dev_log(sys, 3, p, pos);
    }

    if s.in_chan < 0 || s.out_chan < 0 {
        return StepReturn::Continue;
    }

    // Need at least the 2-byte length prefix to be ready.
    let poll = (sys.channel_poll)(s.in_chan, 0x01); // POLL_IN
    if poll <= 0 || (poll as u32 & 0x01) == 0 {
        return StepReturn::Continue;
    }

    let buf = s.frame_buf.as_mut_ptr();
    let frame_len = match eth_read_frame(sys, s.in_chan, buf, 2 + MAX_FRAME) {
        FrameRead::Empty => return StepReturn::Continue,
        FrameRead::Dropped(_) => {
            s.dropped_full = s.dropped_full.wrapping_add(1);
            return StepReturn::Burst;
        }
        FrameRead::Frame(len) => len,
    };

    let frame_ptr = buf.add(2) as *const u8;
    let pass = if let Some((src, dst)) = classify_syn(frame_ptr, frame_len) {
        let now_ms = dev_millis(sys) as u32;
        let admit = admit_syn(s, &src, &dst, now_ms);
        if !admit {
            s.dropped_syn = s.dropped_syn.wrapping_add(1);
        }
        admit
    } else {
        true
    };

    if pass {
        let total = 2 + frame_len;
        let p = (sys.channel_poll)(s.out_chan, 0x02); // POLL_OUT
        if p > 0 && (p as u32 & 0x02) != 0 {
            (sys.channel_write)(s.out_chan, buf as *const u8, total);
            s.passed = s.passed.wrapping_add(1);
        } else {
            // Downstream full — drop. Higher layers (TCP, ARP) will retry.
            s.dropped_full = s.dropped_full.wrapping_add(1);
        }
    }

    StepReturn::Burst // likely more frames pending.
}

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();

// ============================================================================
// Host-build API — the owner-partitioning SYN-fuse internals (`admit_syn` /
// `classify_syn`) as a minimal, `host-test`-gated public surface, so a host
// build drives the fuse directly while `GuardState`/`RateEntry` fields stay
// private. Never compiled into the PIC firmware.
// ============================================================================
#[cfg(feature = "host-test")]
impl GuardState {
    /// A zeroed fuse with a full table and the given per-remote-IP limit /
    /// window — the state a bind-time `GuardState` reaches after config parse.
    pub fn with_limits(limit: u8, window_ms: u16) -> Self {
        // SAFETY: GuardState is repr(C) POD; zeroing is a valid initial value.
        let mut s: GuardState = unsafe { core::mem::zeroed() };
        s.rate_table_size = MAX_TABLE as u8;
        s.rate_limit_per_ip = limit;
        s.rate_window_ms = window_ms;
        for e in s.table.iter_mut() {
            *e = RateEntry::empty();
        }
        s
    }

    /// Set the rate-table size (0 disables the fuse — every SYN admitted).
    pub fn set_table_size(&mut self, n: u8) {
        self.rate_table_size = n;
    }

    /// Set the aggregate budget (0 derives table size × per-pair limit).
    pub fn set_total_limit(&mut self, n: u16) {
        self.rate_limit_total = n;
    }

    /// SYNs dropped by the aggregate budget.
    pub fn dropped_total(&self) -> u32 {
        self.dropped_total
    }

    /// Run one IPv4 SYN through the fuse against the `(dst, src)` key.
    /// Returns whether it is admitted.
    pub fn admit(&mut self, src_ip: u32, dst_ip: u32, now_ms: u32) -> bool {
        self.admit_addr(&v4_mapped(src_ip), &v4_mapped(dst_ip), now_ms)
    }

    /// [`Self::admit`] for any address the table keys.
    pub fn admit_addr(&mut self, src: &Addr, dst: &Addr, now_ms: u32) -> bool {
        // SAFETY: touches only `self`'s POD table; no syscalls.
        unsafe { admit_syn(self, src, dst, now_ms) }
    }

    /// Extract `(src, dst)` from a raw SYN frame, or `None` if it is not a
    /// pure TCP SYN (IPv4 mapped).
    pub fn classify(frame: &[u8]) -> Option<(Addr, Addr)> {
        // SAFETY: `classify_syn` reads at most `frame.len()` bytes.
        unsafe { classify_syn(frame.as_ptr(), frame.len()) }
    }
}
