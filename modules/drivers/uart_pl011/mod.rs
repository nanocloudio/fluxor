//! UART Driver — PIC module provider
//!
//! Drives the PL011 through the kernel's raw register claims and serves the
//! `uart` contract (`abi::contracts::hal::uart`, id 0x000A): a transmit and
//! a receive ring per bus, pumped against the FIFOs each step. `READ` and
//! `WRITE` take the contract's one `io` form — bytes in `data`, no `arg`,
//! the count moved as the answer — and copy between a ring and `data`. A
//! call that can move nothing (an empty receive ring, a full transmit ring)
//! answers `RETRY`, and the step that next moves bytes on the bus wakes the
//! callers told so.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

const MAX_HANDLES: usize = 4;
const MAX_BUSES: usize = 2;

// PL011 register offsets
const UARTDR: u8 = 0x00;
const UARTFR: u8 = 0x18;
const UARTIBRD: u8 = 0x24;
const UARTFBRD: u8 = 0x28;
const UARTLCR_H: u8 = 0x2C;
const UARTCR: u8 = 0x30;
const UARTIMSC: u8 = 0x38;
const UARTDMACR: u8 = 0x48;

// UARTFR bits
const FR_TXFF: u32 = 1 << 5; // TX FIFO full
const FR_RXFE: u32 = 1 << 4; // RX FIFO empty

/// Bytes each ring of a bus holds.
const RING: usize = 256;
/// Bytes moved each way per bus per step.
const BURST: usize = 32;

/// Bits in half the 32-byte PL011 FIFO at 8N1 (16 bytes x 10 bits): the
/// FIFOs raise no interrupt here, so an open bus is pumped every time this
/// many bits can have crossed the wire.
const HALF_FIFO_BITS: u32 = 160;
/// Baud assumed until `CONFIGURE` names one.
const DEFAULT_BAUD: u32 = 115_200;

#[repr(C)]
struct UartHandle {
    in_use: u8,
    bus_id: u8,
    owner: u8,
    _pad: u8,
}

/// A bus's transmit and receive rings, shared by every handle open on it.
#[repr(C)]
struct BusRings {
    tx: [u8; RING],
    rx: [u8; RING],
    tx_head: u16,
    tx_len: u16,
    rx_head: u16,
    rx_len: u16,
    /// The bus's raw claim while any handle is open on it; negative
    /// otherwise.
    claim: i32,
    /// Microseconds for half a FIFO at the bus's baud: the pump window.
    window_us: u32,
}

/// `n / d` by binary long division (no runtime divide instruction).
fn udiv(n: u32, d: u32) -> u32 {
    if d == 0 {
        return u32::MAX;
    }
    let mut q = 0u32;
    let mut r = 0u64;
    let mut bit = 32u32;
    while bit > 0 {
        bit -= 1;
        r = (r << 1) | ((n >> bit) & 1) as u64;
        if r >= d as u64 {
            r -= d as u64;
            q |= 1 << bit;
        }
    }
    q
}

/// The pump window for `baud`.
fn window_for(baud: u32) -> u32 {
    let us = udiv(HALF_FIFO_BITS * 1_000_000, baud);
    if us == 0 {
        1
    } else {
        us
    }
}

#[repr(C)]
struct UartState {
    syscalls: *const SyscallTable,
    in_chan: i32,
    out_chan: i32,
    ctrl_chan: i32,
    handles: [UartHandle; MAX_HANDLES],
    buses: [BusRings; MAX_BUSES],
    step_count: u32,
    next_handle: u8,
    ready_reported: u8,
    _pad: [u8; 2],
}

use abi::platform::rp::uart_raw::{REG_READ as UART_REG_READ, REG_WRITE as UART_REG_WRITE};

unsafe fn uart_reg_write(sys: &SyscallTable, claim: i32, offset: u8, val: u32) {
    let mut buf = [0u8; 5];
    let bp = buf.as_mut_ptr();
    *bp = offset;
    let v = val.to_le_bytes();
    *bp.add(1) = v[0];
    *bp.add(2) = v[1];
    *bp.add(3) = v[2];
    *bp.add(4) = v[3];
    (sys.provider_call)(claim, UART_REG_WRITE, bp, 5, core::ptr::null_mut(), 0);
}

unsafe fn uart_reg_read(sys: &SyscallTable, claim: i32, offset: u8) -> u32 {
    let mut buf = [0u8; 5];
    let bp = buf.as_mut_ptr();
    *bp = offset;
    (sys.provider_call)(claim, UART_REG_READ, bp, 5, core::ptr::null_mut(), 0);
    u32::from_le_bytes([*bp.add(1), *bp.add(2), *bp.add(3), *bp.add(4)])
}

unsafe fn configure_uart(sys: &SyscallTable, claim: i32, baud: u32) {
    // Disable UART
    uart_reg_write(sys, claim, UARTCR, 0);

    // Baud rate: IBRD = clk_peri / (16 * baud), FBRD = fractional * 64;
    // the RP platform runs clk_peri from the USB PLL at 48 MHz whatever the
    // core clock. Shift-based division avoids panic_const_div_by_zero in PIC.
    let fsys = 48_000_000u32;
    let divisor = baud << 4; // baud * 16
                             // Integer division via repeated subtraction (baud rates are small)
    let mut ibrd = 0u32;
    let mut rem = fsys;
    while rem >= divisor {
        rem -= divisor;
        ibrd += 1;
    }
    // Fractional: (rem * 64) / divisor
    let mut fbrd = 0u32;
    let mut frac_rem = rem << 6; // rem * 64
    while frac_rem >= divisor {
        frac_rem -= divisor;
        fbrd += 1;
    }
    uart_reg_write(sys, claim, UARTIBRD, ibrd);
    uart_reg_write(sys, claim, UARTFBRD, fbrd);

    // 8N1 + FIFO enable
    uart_reg_write(sys, claim, UARTLCR_H, (0x3 << 5) | (1 << 4)); // WLEN=8, FEN=1

    // Disable interrupts and DMA
    uart_reg_write(sys, claim, UARTIMSC, 0);
    uart_reg_write(sys, claim, UARTDMACR, 0);

    // Enable UART + TX + RX
    uart_reg_write(sys, claim, UARTCR, 0x301); // UARTEN + TXE + RXE
}

/// Whether any open handle names `bus`.
fn bus_open(s: &UartState, bus: u8) -> bool {
    s.handles.iter().any(|h| h.in_use != 0 && h.bus_id == bus)
}

/// Move up to [`BURST`] bytes each way between `bus`'s rings and its FIFOs.
/// Whether any byte moved.
unsafe fn pump_bus(s: &mut UartState, bus: u8) -> bool {
    let sys = &*s.syscalls;
    let r = &mut s.buses[bus as usize];
    let claim = r.claim;
    let mut n = 0usize;
    while n < BURST && r.tx_len > 0 {
        if uart_reg_read(sys, claim, UARTFR) & FR_TXFF != 0 {
            break;
        }
        uart_reg_write(sys, claim, UARTDR, r.tx[r.tx_head as usize] as u32);
        r.tx_head = ((r.tx_head as usize + 1) % RING) as u16;
        r.tx_len -= 1;
        n += 1;
    }
    let sent = n;
    n = 0;
    while n < BURST && (r.rx_len as usize) < RING {
        if uart_reg_read(sys, claim, UARTFR) & FR_RXFE != 0 {
            break;
        }
        let byte = uart_reg_read(sys, claim, UARTDR) as u8;
        let at = (r.rx_head as usize + r.rx_len as usize) % RING;
        r.rx[at] = byte;
        r.rx_len += 1;
        n += 1;
    }
    sent != 0 || n != 0
}

/// Queue `src` on the transmit ring; the bytes it took.
fn ring_put(r: &mut BusRings, src: &[u8]) -> usize {
    let room = RING - r.tx_len as usize;
    let n = if src.len() < room { src.len() } else { room };
    let mut i = 0usize;
    while i < n {
        let at = (r.tx_head as usize + r.tx_len as usize + i) % RING;
        r.tx[at] = src[i];
        i += 1;
    }
    r.tx_len += n as u16;
    n
}

/// Take received bytes into `dst`; the bytes taken.
fn ring_take(r: &mut BusRings, dst: &mut [u8]) -> usize {
    let n = if dst.len() < r.rx_len as usize {
        dst.len()
    } else {
        r.rx_len as usize
    };
    let mut i = 0usize;
    while i < n {
        dst[i] = r.rx[(r.rx_head as usize + i) % RING];
        i += 1;
    }
    r.rx_head = ((r.rx_head as usize + n) % RING) as u16;
    r.rx_len -= n as u16;
    n
}

const UART_OPEN: u32 = abi::registry::uart::OPEN;
const UART_CLOSE: u32 = abi::registry::uart::CLOSE;
const UART_WRITE: u32 = abi::registry::uart::WRITE;
const UART_READ: u32 = abi::registry::uart::READ;
const UART_POLL: u32 = abi::registry::uart::POLL;
const UART_CONFIGURE: u32 = abi::registry::uart::CONFIGURE;

/// # Safety
/// Kernel provider-dispatch entry point: `state` is the instance block this
/// module's `module_new` initialised, `arg` points to `arg_len` bytes and
/// `data` to `data_len` bytes (either may be null when its length is 0),
/// both valid for the call.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_provider_dispatch"]
pub unsafe extern "C" fn module_provider_dispatch(
    state: *mut u8,
    handle: i32,
    opcode: u32,
    arg: *mut u8,
    arg_len: usize,
    data: *mut u8,
    data_len: usize,
) -> i32 {
    let s = &mut *(state as *mut UartState);
    let arg: &[u8] = if arg.is_null() {
        &[]
    } else {
        core::slice::from_raw_parts(arg, arg_len)
    };

    if opcode == UART_OPEN {
        let Some(&bus) = arg.first() else {
            return answer::INVALID;
        };
        if bus as usize >= MAX_BUSES {
            return answer::INVALID;
        }
        let Some(idx) = (0..MAX_HANDLES)
            .map(|i| (s.next_handle as usize + i) % MAX_HANDLES)
            .find(|&idx| s.handles[idx].in_use == 0)
        else {
            return answer::BUSY;
        };
        // The first handle on a bus claims it. Every claim mints a kernel
        // handle, so the bus keeps this one until its last handle closes.
        if !bus_open(s, bus) {
            let sys = &*s.syscalls;
            let claim = dev_raw_claim(sys, abi::platform::rp::raw_claim::family::UART, bus);
            if claim < 0 {
                return claim;
            }
            s.buses[bus as usize].claim = claim;
        }
        let hp = &mut s.handles[idx];
        hp.in_use = 1;
        hp.bus_id = bus;
        s.next_handle = ((idx + 1) % MAX_HANDLES) as u8;
        return idx as i32;
    }

    if handle < 0 {
        return answer::INVALID;
    }
    let idx = handle as usize;
    if idx >= MAX_HANDLES || s.handles[idx].in_use == 0 {
        return answer::INVALID;
    }
    let bus = s.handles[idx].bus_id;

    match opcode {
        UART_CLOSE => {
            s.handles[idx].in_use = 0;
            if !bus_open(s, bus) {
                let r = &mut s.buses[bus as usize];
                ((*s.syscalls).provider_close)(r.claim);
                r.claim = -1;
            }
            0
        }
        // `uart::io`: the bytes are `data`, an `arg` is a call on another
        // form and is refused before any byte moves.
        UART_WRITE => {
            if arg.len() != abi::contracts::hal::uart::io::ARG_LEN {
                return answer::INVALID;
            }
            if data.is_null() || data_len == 0 {
                return 0;
            }
            let src = core::slice::from_raw_parts(data, data_len);
            let n = ring_put(&mut s.buses[bus as usize], src);
            if n == 0 {
                // Full: the step that drains the ring wakes the caller.
                return answer::RETRY;
            }
            // The bytes go out from the next step.
            dev_wake_self(&*s.syscalls);
            n as i32
        }
        UART_READ => {
            if arg.len() != abi::contracts::hal::uart::io::ARG_LEN {
                return answer::INVALID;
            }
            if data.is_null() || data_len == 0 {
                return 0;
            }
            let dst = core::slice::from_raw_parts_mut(data, data_len);
            match ring_take(&mut s.buses[bus as usize], dst) {
                // Nothing has arrived: the step that receives wakes the
                // caller.
                0 => answer::RETRY,
                n => n as i32,
            }
        }
        UART_POLL => s.buses[bus as usize].tx_len as i32,
        UART_CONFIGURE => {
            // arg=[baud:u32 LE] (4 bytes)
            let Some(b) = arg.get(..4) else {
                return answer::INVALID;
            };
            let baud = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            let sys = &*s.syscalls;
            configure_uart(sys, s.buses[bus as usize].claim, baud);
            s.buses[bus as usize].window_us = window_for(baud);
            0
        }
        _ => answer::UNKNOWN_OP,
    }
}

fluxor_rt::module_facts! { state: UartState }

// Same figure as data, so `pack` records it in the manifest and a graph's
// state-arena demand is summable host-side.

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
        if state_size < core::mem::size_of::<UartState>() {
            return abi::answer::NO_MEMORY;
        }
        let s = &mut *(state as *mut UartState);
        s.syscalls = syscalls as *const SyscallTable;
        s.in_chan = in_chan;
        s.out_chan = out_chan;
        s.ctrl_chan = ctrl_chan;
        for r in s.buses.iter_mut() {
            r.claim = -1;
            r.window_us = window_for(DEFAULT_BAUD);
        }

        let sys = &*s.syscalls;
        dev_log(sys, 3, b"[uart] ready".as_ptr(), 11);
        0
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut UartState);
    let mut next_us = 0u32;
    let mut moved = false;
    let mut bus = 0u8;
    while (bus as usize) < MAX_BUSES {
        if bus_open(s, bus) {
            moved |= pump_bus(s, bus);
            let w = s.buses[bus as usize].window_us;
            if next_us == 0 || w < next_us {
                next_us = w;
            }
        }
        bus += 1;
    }
    if moved {
        // Room or bytes for a caller told `RETRY`.
        dev_notify_waiters(&*s.syscalls);
    }
    // Pumped again once half a FIFO can have crossed the wire, only while a
    // bus is open.
    if next_us != 0 {
        dev_wake_in(&*s.syscalls, next_us);
    }
    // Ready on the first step: nothing is brought up before a consumer's
    // first open, and the scheduler holds this provider's consumers until
    // it reports Ready.
    if s.ready_reported == 0 {
        s.ready_reported = 1;
        return StepReturn::Ready;
    }
    StepReturn::Continue
}

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
