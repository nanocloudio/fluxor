//! Virtio-net PIC Module — QEMU virt aarch64 network driver
//!
//! Exchanges Ethernet frames with the QEMU virtual NIC via virtio-mmio.
//! Analogous to cyw43 on RP: a driver module that bridges raw frames
//! to/from the ip module via channels.
//!
//! # Channels
//!
//! - `in[0]`: Ethernet frames from ip module (for TX)
//! - `out[0]`: Ethernet frames to ip module (from RX)
//!
//! # Init Sequence
//!
//! 1. Scan MMIO slots (0x0a000000, stride 0x200) for device_id=1 (net)
//! 2. Virtio handshake: reset → ack → driver → features → driver_ok
//! 3. Setup RX + TX virtqueues (legacy v1)
//! 4. Pre-fill RX descriptors
//! 5. Send MAC announcement (ethertype 0x0000) on out_chan, and report
//!    Ready on that step
//! 6. Poll: RX used ring → out_chan, in_chan → TX available ring
//!
//! Declares `deferred_ready`: the non-deferred modules downstream of
//! it are not stepped until it reports Ready, so it reports Ready once the
//! device is up and its MAC is announced.

#![no_std]

use core::ffi::c_void;
use core::ptr::{read_volatile, write_volatile};

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

// ============================================================================
// Constants
// ============================================================================

const QUEUE_SIZE: usize = 16;
const NET_HDR_SIZE: usize = 10;
const MAX_FRAME_SIZE: usize = 1514;
const BUF_SIZE: usize = 1536; // >= NET_HDR + MAX_FRAME, rounded for alignment

const VERSION: usize = 0x004;
const DEVICE_FEATURES: usize = 0x010;
const DEVICE_FEATURES_SEL: usize = 0x014;
const DRIVER_FEATURES: usize = 0x020;
const DRIVER_FEATURES_SEL: usize = 0x024;
const GUEST_PAGE_SIZE: usize = 0x028;
const QUEUE_SEL: usize = 0x030;
const QUEUE_NUM_MAX: usize = 0x034;
const QUEUE_NUM: usize = 0x038;
const QUEUE_ALIGN_REG: usize = 0x03c;
const QUEUE_PFN: usize = 0x040;
const QUEUE_READY: usize = 0x044;
const QUEUE_NOTIFY: usize = 0x050;
const INTERRUPT_STATUS: usize = 0x060;
const INTERRUPT_ACK: usize = 0x064;
const STATUS_REG: usize = 0x070;
const QUEUE_DESC_LOW: usize = 0x080;
const QUEUE_DESC_HIGH: usize = 0x084;
const QUEUE_DRIVER_LOW: usize = 0x090;
const QUEUE_DRIVER_HIGH: usize = 0x094;
const QUEUE_DEVICE_LOW: usize = 0x0a0;
const QUEUE_DEVICE_HIGH: usize = 0x0a4;
const CONFIG_SPACE: usize = 0x100;

const STATUS_ACK: u32 = 1;
const STATUS_DRIVER: u32 = 2;
const STATUS_FEATURES_OK: u32 = 8;
const STATUS_DRIVER_OK: u32 = 4;
const VIRTIO_NET_F_MAC: u32 = 1 << 5;
const VIRTIO_NET_F_STATUS: u32 = 1 << 16;
const VRING_DESC_F_WRITE: u16 = 2;

// Virtqueue layout sizes (QUEUE_SIZE=16):
//   Descriptors: 16 * 16 = 256 bytes (16-aligned)
//   Driver (avail) ring: 6 + 2*16 = 38 bytes (2-aligned)
//   Device (used) ring: 6 + 8*16 = 134 bytes (4-aligned)
const VQ_DESC_SIZE: usize = QUEUE_SIZE * 16; // 256
const VQ_USED_SIZE: usize = 6 + 8 * QUEUE_SIZE; // 134
                                                // Per virtqueue (v1 legacy): page-aligned, desc+avail in first page, used at +4096.
                                                // Needs 4096 + VQ_USED_SIZE = 4230 bytes, plus page-alignment overhead (~4096).
                                                // v2 modern: desc + avail + used contiguous, much smaller. We size for v1 (worst case).
const VQ_LEGACY_SIZE: usize = 4096 + VQ_USED_SIZE; // 4230

// State layout offsets (computed in module_new for alignment)
// Metadata (256 bytes) → RXQ (page-aligned) → TXQ (page-aligned) → RX_BUFS → TX_BUF
const META_SIZE: usize = 256;
// The virtqueues start at the first page boundary past `META_SIZE`, so the
// state struct must fit inside it or its tail would overlap the rings.
const _: () = assert!(core::mem::size_of::<VirtioNetState>() <= META_SIZE);
const RX_BUFS_TOTAL: usize = QUEUE_SIZE * BUF_SIZE; // 16 * 1524 = 24384
const TX_BUF_TOTAL: usize = BUF_SIZE; // 1524

// Total state: metadata + 2 queues (page-aligned) + buffers + alignment slack
const STATE_SIZE: usize =
    META_SIZE + 4096 + VQ_LEGACY_SIZE + 4096 + VQ_LEGACY_SIZE + RX_BUFS_TOTAL + TX_BUF_TOTAL;

// ============================================================================
// State (in metadata region)
// ============================================================================

#[repr(C)]
struct VirtQueue {
    desc: usize,     // descriptor table base
    avail: usize,    // driver (available) ring base
    used: usize,     // device (used) ring base
    last_used: u16,  // driver-side tracking
    next_avail: u16, // driver-side avail index tracking
}

#[repr(C)]
struct VirtioNetState {
    syscalls: *const SyscallTable,
    in_chan: i32,
    out_chan: i32,
    ctrl_chan: i32,
    device_base: usize,
    mac_addr: [u8; 6],
    initialized: u8,
    mac_announced: u8,
    /// TX records dropped as malformed (`note_tx_malformed`).
    tx_malformed: u32,
    // Virtqueues
    rxq: VirtQueue,
    txq: VirtQueue,
    // Buffer pointers
    rx_bufs_ptr: usize,
    tx_buf_ptr: usize,
    // Interrupt-driven RX event, bound to the transport's level line.
    irq_event: i32,
    irq_line: u32,
}

// ============================================================================
// MMIO helpers
// ============================================================================

unsafe fn mmio_read(base: usize, offset: usize) -> u32 {
    read_volatile((base + offset) as *const u32)
}

unsafe fn mmio_write(base: usize, offset: usize, val: u32) {
    write_volatile((base + offset) as *mut u32, val)
}

// ============================================================================
// Virtqueue helpers (operate on raw pointers)
// ============================================================================

// Descriptor: 16 bytes each
// [addr: u64, len: u32, flags: u16, next: u16]
unsafe fn desc_set(desc_base: usize, i: usize, addr: u64, len: u32, flags: u16) {
    let p = desc_base + i * 16;
    write_volatile(p as *mut u64, addr);
    write_volatile((p + 8) as *mut u32, len);
    write_volatile((p + 12) as *mut u16, flags);
    write_volatile((p + 14) as *mut u16, 0); // next
}

// Avail (driver) ring: [flags: u16, idx: u16, ring[N]: u16]
unsafe fn avail_set_idx(avail_base: usize, idx: u16) {
    write_volatile((avail_base + 2) as *mut u16, idx)
}

unsafe fn avail_ring_set(avail_base: usize, slot: usize, val: u16) {
    write_volatile((avail_base + 4 + slot * 2) as *mut u16, val)
}

// Used (device) ring: [flags: u16, idx: u16, ring[N]: {id: u32, len: u32}]

/// Whether the device asked not to be notified of new buffers
/// (`VRING_USED_F_NO_NOTIFY`): it is polling the ring itself, and a doorbell is
/// only an exit to its emulator. Read after [`kick_barrier`], so the flag seen
/// is not older than the index just published.
unsafe fn device_wants_notify(used_base: usize) -> bool {
    read_volatile(used_base as *const u16) & 1 == 0
}

unsafe fn used_idx(used_base: usize) -> u16 {
    read_volatile((used_base + 2) as *const u16)
}

unsafe fn used_ring_id(used_base: usize, slot: usize) -> u32 {
    read_volatile((used_base + 4 + slot * 8) as *const u32)
}

unsafe fn used_ring_len(used_base: usize, slot: usize) -> u32 {
    read_volatile((used_base + 4 + slot * 8 + 4) as *const u32)
}

/// A full barrier between publishing `avail.idx` and what follows it: reading
/// the device's `used.flags`, then the `QUEUE_NOTIFY` write. Without it the
/// flag can be read before the publish is visible, and a notify can reach the
/// device before the index it announces.
///
/// `dsb sy` on aarch64 covers the full system shareability domain, which the
/// device sits outside of; a `dmb ish` orders only the inner-shareable one.
/// Mirrors `kernel::sys::hal::dma_kick_barrier`.
#[inline(always)]
fn kick_barrier() {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: a barrier; it touches no memory and no register.
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "aarch64"))]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

// ============================================================================
// Device init
// ============================================================================

/// QEMU virt's virtio-mmio transports: 32 windows from here, `STRIDE`
/// apart, transport `i` raising GIC INTID `FIRST_INTID + i`.
const VIRTIO_MMIO_BASE: usize = 0x0a00_0000;
const VIRTIO_MMIO_STRIDE: usize = 0x200;
const VIRTIO_MMIO_COUNT: usize = 32;
const VIRTIO_MMIO_FIRST_INTID: u32 = 48;

unsafe fn find_net_device() -> usize {
    let mut addr = VIRTIO_MMIO_BASE;
    let mut i = 0;
    while i < VIRTIO_MMIO_COUNT {
        let magic = read_volatile(addr as *const u32);
        let device_id = read_volatile((addr + 0x008) as *const u32);
        if magic == 0x74726976 && device_id == 1 {
            return addr;
        }
        addr += VIRTIO_MMIO_STRIDE;
        i += 1;
    }
    0
}

/// Setup a virtqueue (v2 modern): split desc/avail/used addresses.
unsafe fn setup_queue_v2(base: usize, queue_idx: u32, vq: &VirtQueue) -> bool {
    mmio_write(base, QUEUE_SEL, queue_idx);
    let max = mmio_read(base, QUEUE_NUM_MAX);
    if max == 0 || (max as usize) < QUEUE_SIZE {
        return false;
    }
    mmio_write(base, QUEUE_NUM, QUEUE_SIZE as u32);

    let desc = vq.desc as u64;
    let avail = vq.avail as u64;
    let used = vq.used as u64;
    mmio_write(base, QUEUE_DESC_LOW, desc as u32);
    mmio_write(base, QUEUE_DESC_HIGH, (desc >> 32) as u32);
    mmio_write(base, QUEUE_DRIVER_LOW, avail as u32);
    mmio_write(base, QUEUE_DRIVER_HIGH, (avail >> 32) as u32);
    mmio_write(base, QUEUE_DEVICE_LOW, used as u32);
    mmio_write(base, QUEUE_DEVICE_HIGH, (used >> 32) as u32);

    mmio_write(base, QUEUE_READY, 1);
    true
}

/// Setup a virtqueue (v1 legacy): PFN-based with desc+avail contiguous, used at 4096 offset.
/// Requires desc and avail to be contiguous starting at a page-aligned address,
/// with used ring at +4096 from the descriptor table base.
unsafe fn setup_queue_v1(base: usize, queue_idx: u32, vq: &mut VirtQueue, page_buf: usize) -> bool {
    mmio_write(base, QUEUE_SEL, queue_idx);
    let max = mmio_read(base, QUEUE_NUM_MAX);
    if max == 0 || (max as usize) < QUEUE_SIZE {
        return false;
    }
    mmio_write(base, QUEUE_NUM, QUEUE_SIZE as u32);
    mmio_write(base, QUEUE_ALIGN_REG, 4096);
    mmio_write(base, QUEUE_PFN, (page_buf as u64 / 4096) as u32);

    // Legacy layout: desc at base, avail immediately after, used at +4096
    vq.desc = page_buf;
    vq.avail = page_buf + VQ_DESC_SIZE;
    vq.used = page_buf + 4096;
    true
}

unsafe fn init_device(s: &mut VirtioNetState) -> bool {
    let base = find_net_device();
    if base == 0 {
        return false;
    }
    s.device_base = base;

    let ver = mmio_read(base, VERSION);
    if ver != 1 && ver != 2 {
        return false;
    }

    // Reset + handshake
    mmio_write(base, STATUS_REG, 0);
    mmio_write(base, STATUS_REG, STATUS_ACK);
    mmio_write(base, STATUS_REG, STATUS_ACK | STATUS_DRIVER);

    // Features: negotiate VIRTIO_NET_F_MAC
    mmio_write(base, DEVICE_FEATURES_SEL, 0);
    let features = mmio_read(base, DEVICE_FEATURES);
    mmio_write(base, DRIVER_FEATURES_SEL, 0);
    // Only negotiate features we actually handle. Accepting MRG_RXBUF
    // (bit 15) without providing 12-byte header buffers causes QEMU to
    // silently drop all RX frames (buffer too small check fails).
    let wanted = VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS;
    mmio_write(base, DRIVER_FEATURES, features & wanted);

    if ver == 1 {
        // Legacy: set guest page size before queue setup
        mmio_write(base, GUEST_PAGE_SIZE, 4096);
    } else {
        // Modern: FEATURES_OK step
        mmio_write(
            base,
            STATUS_REG,
            STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK,
        );
        let status = mmio_read(base, STATUS_REG);
        if status & STATUS_FEATURES_OK == 0 {
            return false;
        }
    }

    // Setup queues — v1 needs page-aligned contiguous buffers, v2 uses split addresses
    if ver == 1 {
        // For v1, we need page-aligned buffers for the legacy PFN layout.
        // Recompute: desc+avail in first page, used starts at +4096.
        let rxq_page = (s.rxq.desc + 4095) & !4095; // page-align
        if !setup_queue_v1(base, 0, &mut s.rxq, rxq_page) {
            return false;
        }
        let txq_page = (s.txq.desc + 4095) & !4095;
        if !setup_queue_v1(base, 1, &mut s.txq, txq_page) {
            return false;
        }
    } else {
        if !setup_queue_v2(base, 0, &s.rxq) {
            return false;
        }
        if !setup_queue_v2(base, 1, &s.txq) {
            return false;
        }
    }

    // Pre-fill RX descriptors
    let mut i = 0usize;
    while i < QUEUE_SIZE {
        let buf_addr = s.rx_bufs_ptr + i * BUF_SIZE;
        desc_set(
            s.rxq.desc,
            i,
            buf_addr as u64,
            BUF_SIZE as u32,
            VRING_DESC_F_WRITE,
        );
        avail_ring_set(s.rxq.avail, i, i as u16);
        i += 1;
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    avail_set_idx(s.rxq.avail, QUEUE_SIZE as u16);
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    s.rxq.next_avail = QUEUE_SIZE as u16;

    // Read MAC
    if features & VIRTIO_NET_F_MAC != 0 {
        let mp = s.mac_addr.as_mut_ptr();
        i = 0;
        while i < 6 {
            *mp.add(i) = read_volatile((base + CONFIG_SPACE + i) as *const u8);
            i += 1;
        }
    }

    // Driver OK
    if ver == 1 {
        mmio_write(
            base,
            STATUS_REG,
            STATUS_ACK | STATUS_DRIVER | STATUS_DRIVER_OK,
        );
    } else {
        mmio_write(
            base,
            STATUS_REG,
            STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
        );
    }

    // Notify RX queue that buffers are available
    mmio_write(base, QUEUE_NOTIFY, 0);

    s.initialized = 1;
    true
}

// ============================================================================
// RX/TX
// ============================================================================

/// Hand received frames to `ip`, up to the step's budget. True when the
/// budget ran out with the used ring still holding frames.
unsafe fn poll_rx(s: &mut VirtioNetState) -> bool {
    if s.initialized == 0 || s.out_chan < 0 {
        return false;
    }
    let sys = &*s.syscalls;

    let mut count = 0;
    let mut refilled = false;
    while count < 4 {
        let ui = used_idx(s.rxq.used);
        let lu = s.rxq.last_used;
        if lu == ui {
            break;
        }

        let slot = (lu as usize) % QUEUE_SIZE;
        let desc_idx = used_ring_id(s.rxq.used, slot) as usize;
        let total_len = used_ring_len(s.rxq.used, slot) as usize;

        if total_len > NET_HDR_SIZE && total_len <= BUF_SIZE && desc_idx < QUEUE_SIZE {
            // A frame reaches `ip` as one record, `[len:u16 LE][frame]`. The
            // two length bytes go in the virtio-net header just ahead of the
            // frame, which the device wrote and nothing reads now, so the
            // record is written whole without copying the frame. A channel
            // with no room leaves the frame in the used ring for a later
            // step: the device sees its ring fill and holds, which is the
            // backpressure the link expects, not a frame silently gone.
            let poll = (sys.channel_poll)(s.out_chan, POLL_OUT);
            if poll <= 0 || (poll as u32 & POLL_OUT) == 0 {
                break;
            }
            let frame_ptr = (s.rx_bufs_ptr + desc_idx * BUF_SIZE + NET_HDR_SIZE) as *mut u8;
            let frame_len = total_len - NET_HDR_SIZE;
            let record = frame_ptr.sub(2);
            write_volatile(record, frame_len as u8);
            write_volatile(record.add(1), (frame_len >> 8) as u8);
            (sys.channel_write)(s.out_chan, record as *const u8, 2 + frame_len);
        }

        // Recycle descriptor back to avail ring
        s.rxq.last_used = lu.wrapping_add(1);
        let ai = s.rxq.next_avail;
        let avail_slot = (ai as usize) % QUEUE_SIZE;
        avail_ring_set(s.rxq.avail, avail_slot, desc_idx as u16);
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        s.rxq.next_avail = ai.wrapping_add(1);
        avail_set_idx(s.rxq.avail, s.rxq.next_avail);
        refilled = true;

        count += 1;
    }
    if refilled {
        kick_barrier();
        if device_wants_notify(s.rxq.used) {
            mmio_write(s.device_base, QUEUE_NOTIFY, 0);
        }
    }
    count == 4 && used_idx(s.rxq.used) != s.rxq.last_used
}

/// Count a malformed TX record, and say so: on the first, and at every
/// power of two after, so a stream gone out of step is visible without
/// flooding the log.
unsafe fn note_tx_malformed(s: &mut VirtioNetState, sys: &SyscallTable) {
    s.tx_malformed = s.tx_malformed.wrapping_add(1);
    if s.tx_malformed.is_power_of_two() {
        let mut line = [0u8; 48];
        let head = b"[virtio_net] tx malformed n=";
        line[..head.len()].copy_from_slice(head);
        let n = head.len() + fmt_u32_raw(line.as_mut_ptr().add(head.len()), s.tx_malformed);
        dev_log(sys, 2, line.as_ptr(), n);
    }
}

unsafe fn poll_tx(s: &mut VirtioNetState) {
    if s.initialized == 0 || s.in_chan < 0 {
        return;
    }
    let sys = &*s.syscalls;

    // One transmit buffer and one descriptor: the frame offered last step
    // must be in the used ring before the buffer is written again, else
    // the device could read a frame half overwritten. Until then the next
    // frame waits in the channel.
    let ui = used_idx(s.txq.used);
    if ui != s.txq.next_avail {
        return;
    }
    s.txq.last_used = ui;

    // Read one frame from in_chan and transmit
    let poll = (sys.channel_poll)(s.in_chan, POLL_IN);
    if poll <= 0 || (poll as u32 & POLL_IN) == 0 {
        return;
    }

    let tx_buf = s.tx_buf_ptr as *mut u8;
    // Zero virtio-net header
    let mut i = 0;
    while i < NET_HDR_SIZE {
        write_volatile(tx_buf.add(i), 0);
        i += 1;
    }
    // One record, `[len:u16 LE][frame]`, the frame landing after the
    // virtio-net header. `ip` writes each record whole in one channel write,
    // so a short header, a length no ethernet frame has, or a short body
    // means a malformed stream, not a record still arriving: it is dropped
    // and counted (`tx_malformed`, logged) rather than sent as noise. A
    // byte stream that has gone out of step does not find its records
    // again, which is why it is reported.
    let mut fhdr = [0u8; 2];
    let hn = (sys.channel_read)(s.in_chan, fhdr.as_mut_ptr(), 2);
    if hn <= 0 {
        return;
    }
    let want = if hn == 2 {
        (fhdr[0] as usize) | ((fhdr[1] as usize) << 8)
    } else {
        0
    };
    if want == 0 || want > MAX_FRAME_SIZE {
        note_tx_malformed(s, sys);
        return;
    }
    let r = (sys.channel_read)(s.in_chan, tx_buf.add(NET_HDR_SIZE), want);
    if r as usize != want {
        note_tx_malformed(s, sys);
        return;
    }

    let total = NET_HDR_SIZE + want;

    // Submit to TX queue
    desc_set(s.txq.desc, 0, tx_buf as u64, total as u32, 0);
    let ai = s.txq.next_avail;
    avail_ring_set(s.txq.avail, (ai as usize) % QUEUE_SIZE, 0);
    s.txq.next_avail = ai.wrapping_add(1);
    avail_set_idx(s.txq.avail, s.txq.next_avail);
    // After `avail_set_idx`, not before: `avail.idx` is the publish the
    // notify announces, so it is the store the barrier must order.
    kick_barrier();
    if device_wants_notify(s.txq.used) {
        mmio_write(s.device_base, QUEUE_NOTIFY, 1);
    }
}

// ============================================================================
// Module ABI
// ============================================================================

fluxor_rt::module_facts! { state: [u8; STATE_SIZE] }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[unsafe(no_mangle)]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return abi::answer::INVALID;
        }
        if state_size < STATE_SIZE {
            return abi::answer::NO_MEMORY;
        }

        let s = &mut *(state as *mut VirtioNetState);
        s.syscalls = syscalls as *const SyscallTable;
        s.in_chan = in_chan;
        s.out_chan = out_chan;
        s.ctrl_chan = ctrl_chan;

        // Compute page-aligned addresses for virtqueue areas.
        // v1 legacy requires page-aligned PFN with desc+avail in first page, used at +4096.
        // v2 modern requires desc 16-aligned, avail 2-aligned, used 4-aligned.
        // We allocate for v1 (page-aligned, larger) which also satisfies v2.
        // init_device will rewrite desc/avail/used for whichever version it finds.
        let base = state as usize;
        let rxq_page = (base + META_SIZE + 4095) & !4095; // page-align

        // Initial layout (will be overwritten by setup_queue_v1 or kept for v2)
        s.rxq.desc = rxq_page;
        s.rxq.avail = rxq_page + VQ_DESC_SIZE;
        s.rxq.used = rxq_page + 4096;
        s.rxq.last_used = 0;
        s.rxq.next_avail = 0;

        let txq_page = (rxq_page + VQ_LEGACY_SIZE + 4095) & !4095;
        s.txq.desc = txq_page;
        s.txq.avail = txq_page + VQ_DESC_SIZE;
        s.txq.used = txq_page + 4096;
        s.txq.last_used = 0;
        s.txq.next_avail = 0;

        // Buffers follow
        s.rx_bufs_ptr = txq_page + VQ_LEGACY_SIZE;
        s.tx_buf_ptr = s.rx_bufs_ptr + RX_BUFS_TOTAL;

        // Init device
        if !init_device(s) {
            let sys = &*s.syscalls;
            dev_log(sys, 1, b"[virtio_net] no device".as_ptr(), 22);
            return abi::answer::NO_SUBJECT;
        }

        let sys = &*s.syscalls;

        // Create an event and bind it to the transport's IRQ: QEMU virt's
        // transport `i` raises SPI 16 + `i` (GIC INTID 48 + `i`), a level
        // line the kernel masks as it signals the event; the step
        // acknowledges the transport and re-arms it.
        s.irq_event = dev_event_create(sys);
        if s.irq_event >= 0 {
            let transport = (s.device_base - VIRTIO_MMIO_BASE) / VIRTIO_MMIO_STRIDE;
            s.irq_line = VIRTIO_MMIO_FIRST_INTID + transport as u32;
            dev_irq_bind(
                sys,
                s.irq_event,
                s.irq_line,
                abi::kernel_abi::event::line::LEVEL,
            );
        }

        dev_log(sys, 3, b"[virtio_net] init ok".as_ptr(), 20);
        0
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[unsafe(no_mangle)]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut VirtioNetState);

    // The rings are polled in memory; the interrupt status is read only when
    // the line fired, since every register access is an exit to the device's
    // emulator, which may be busy. The kernel masked the line as it signalled
    // the event: acknowledge the transport, then re-arm the line.
    if s.irq_event >= 0 {
        let sys = &*s.syscalls;
        if dev_event_poll(sys, s.irq_event) > 0 {
            let isr = mmio_read(s.device_base, INTERRUPT_STATUS);
            if isr != 0 {
                mmio_write(s.device_base, INTERRUPT_ACK, isr);
            }
            dev_irq_bind(
                sys,
                s.irq_event,
                s.irq_line,
                abi::kernel_abi::event::line::LEVEL,
            );
        }
    }

    // Send MAC announcement once after init; that step reports Ready.
    let mut ready = false;
    if s.initialized != 0 && s.mac_announced == 0 && s.out_chan >= 0 {
        let mac = s.mac_addr.as_ptr();
        if *mac != 0 || *mac.add(1) != 0 {
            let sys = &*s.syscalls;
            // `[len:u16 LE = 14][frame]`, as every frame record is.
            let mut record = [0u8; 16];
            record[0] = 14;
            let fp = record.as_mut_ptr().add(2);
            let mut m = 0usize;
            while m < 6 {
                let b = *mac.add(m);
                *fp.add(m) = b; // dst = our MAC
                *fp.add(6 + m) = b; // src = our MAC
                m += 1;
            }
            // EtherType 0x0000 = MAC announcement (bytes 12-13 already zero)
            let poll = (sys.channel_poll)(s.out_chan, POLL_OUT);
            if poll > 0 && (poll as u32 & POLL_OUT) != 0 {
                (sys.channel_write)(s.out_chan, record.as_ptr(), 16);
                s.mac_announced = 1;
                ready = true;
                dev_log(sys, 3, b"[virtio_net] mac announced".as_ptr(), 26);
            }
        }
    }

    // RX: the used ring, in memory, for frames the device has written.
    let rx_more = poll_rx(s);

    // TX: one frame record from `ip`, if one is waiting.
    poll_tx(s);

    // The device's interrupt wakes the step for a frame received or a
    // transmit completed, a write from `ip` for a frame to send, and a
    // drained output for a frame the channel refused. The step itself goes
    // again for frames past its budget, and on every pass when no
    // interrupt could be bound (the rings are then only seen by polling).
    if rx_more || s.irq_event < 0 {
        dev_wake_self(&*s.syscalls);
    }

    if ready {
        StepReturn::Ready
    } else {
        StepReturn::Continue
    }
}

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
