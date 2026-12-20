//! Isolation probe — a purpose-built PIC module that runs gated
//! (`protection: isolated`, or `contained`) and demonstrates, one `mode` at a
//! time, that the boundary behaves as designed:
//!
//! | mode | name            | expected result                                          |
//! |------|-----------------|----------------------------------------------------------|
//! | 0    | `self_rw`       | reads+writes its own state, returns Continue             |
//! | 1    | `write_gateway` | writes the kernel's gateway table (read-only) → abort     |
//! | 2    | `oob_read`      | reads far outside its own memory → abort                  |
//! | 3    | `exec_state`    | jumps into its (execute-never) state → instruction abort  |
//! | 4    | `write_code`    | writes its own (read-only) code → permission abort        |
//! | 5    | `done`          | returns Done (clean round-trip)                           |
//! | 6    | `bad_channel`   | reads a channel it does not own → the gateway's DENIED    |
//! | 7    | `spin`          | never returns → forced out at its step deadline           |
//! | 8    | `bad_pointer`   | hands the gateway memory it does not own → BAD_ADDRESS          |
//! | 9    | `overflow`      | recurses until its stack runs out → stack-bound fault     |
//! | 10   | `write_kernel`  | writes kernel RAM just below its own memory → abort       |
//! | 11   | `device_window` | reads its device window's first register and logs it,    |
//! |      |                 | then reads the byte just past the window → abort          |
//! | 12   | `kernel_text`   | runs ungated (privileged) and writes the kernel's        |
//! |      |                 | RAM-resident syscall entry → the node faults               |
//!
//! It is an ordinary SDK module: it reaches the kernel through the
//! `SyscallTable` it was given, which for a gated module is the gateway's —
//! every entry a veneer that traps. Its `module_new` runs gated too, so the
//! `[iso_probe] init` line is itself a gateway call.
//!
//! Modes 1-4 and 7 are expected faults: each becomes a module fault
//! (MON_FAULT plus a kernel log line), the configured fault policy runs, and
//! a healthy sibling keeps stepping. Modes 6 and 8 are refusals the module
//! observes: on the expected answer it returns an error so a restart policy
//! re-steps it; a success would mean the gateway served what it must not.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

// ============================================================================
// Module State
// ============================================================================

#[repr(C)]
struct IsoProbeState {
    /// The syscall table the kernel handed this module — for a gated module
    /// the gateway's, in a kernel-owned page it may read but not write.
    syscalls: *const SyscallTable,
    /// Input channel handle captured at `module_new`. Mode `bad_channel`
    /// derives a deliberately-foreign handle from it.
    in_chan: i32,
    /// Probe mode (see table above).
    mode: u8,
    /// Steps to run cleanly before performing the probed access. Lets the
    /// fixture observe a few healthy EL0 round-trips first.
    delay_steps: u16,
    /// Step counter.
    step_count: u32,
    /// Sentinel the probe writes to (and reads back from) its own state in
    /// mode `self_rw`, proving own-state RW works at EL0.
    sentinel: u32,
    /// Scratch the probe reads OOB values into so the load can't be
    /// optimised away.
    sink: u64,
    /// The device window the graph granted, (base, size); size 0 for none.
    window_base: u64,
    window_size: u32,
}

fluxor_rt::module_facts! { state: IsoProbeState, stack: 512 }
// The recursion in `overflow` has no bound the build can measure; this is
// the stack every other mode needs, which `overflow` then runs past.

const SENTINEL_MAGIC: u32 = 0x5130_B0E0; // "iso probe"

use abi::answer;

/// What a probed step saw: a line naming it on the log, which the rig
/// scenarios read, and the step's error status. A refusal the probe expected
/// answers the refusal's status; a breach (the probed access went through)
/// answers `FAILED`, the line saying which.
/// The period of its steps.
const STEP_PERIOD_US: u32 = 1000;

unsafe fn verdict(s: &IsoProbeState, line: &[u8], status: i32) -> StepReturn {
    unsafe { dev_log(&*s.syscalls, 1, line.as_ptr(), line.len()) };
    StepReturn::error(status)
}

// ============================================================================
// Parameter Definitions
// ============================================================================

mod params_def {
    use super::p_u16;
    use super::p_u8;
    use super::IsoProbeState;

    fluxor_rt::define_params! {
        IsoProbeState;

        1, mode, u8, 0,
            enum { self_rw=0, write_gateway=1, oob_read=2, exec_state=3, write_code=4, done=5, bad_channel=6, spin=7, bad_pointer=8, overflow=9, write_kernel=10, device_window=11 }
            => |s, d, len| { s.mode = p_u8(d, len, 0, 0); };

        2, delay_steps, u16, 3
            => |s, d, len| { s.delay_steps = p_u16(d, len, 0, 3); };
    }
}

// ============================================================================
// Exported functions
// ============================================================================

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    _out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    // Runs gated like `module_step`: `dev_log` below is a gateway call.
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return answer::INVALID;
        }
        if state_size < core::mem::size_of::<IsoProbeState>() {
            return answer::NO_MEMORY;
        }
        let s = &mut *(state as *mut IsoProbeState);
        s.syscalls = syscalls as *const SyscallTable;
        s.in_chan = in_chan;
        s.step_count = 0;
        s.sentinel = 0;
        s.sink = 0;
        let (wb, wz) = device_window(params, params_len).unwrap_or((0, 0));
        s.window_base = wb;
        s.window_size = wz;

        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }

        // The mode in the line, so a rig reading the console knows this
        // image's probe from the previous one's.
        let mut line = *b"[iso_probe] init mode=00";
        let n = line.len();
        line[n - 2] = b'0' + (s.mode / 10) % 10;
        line[n - 1] = b'0' + s.mode % 10;
        dev_log(&*s.syscalls, 3, line.as_ptr(), line.len());
        0 // Ready
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[no_mangle]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // Reports via the return value and via deliberately-raised faults.
    unsafe {
        let s = &mut *(state as *mut IsoProbeState);
        s.step_count += 1;
        // A step a millisecond: the warm-up round trips, then the probe (a
        // probe that keeps running steps on the same period).
        dev_wake_in(&*s.syscalls, STEP_PERIOD_US);

        // A few clean round-trips first so the fixture observes healthy EL0
        // execution before any probed access.
        if s.step_count <= s.delay_steps as u32 {
            // Own-state RW always exercised on the warm-up path.
            s.sentinel = SENTINEL_MAGIC ^ s.step_count;
            if s.sentinel != (SENTINEL_MAGIC ^ s.step_count) {
                // Own state RW broken (should be impossible).
                return verdict(s, b"[iso_probe] own state rw failed", answer::IO_FAILED);
            }
            return StepReturn::Continue;
        }

        match s.mode {
            // Own state read/write works at EL0.
            0 => {
                s.sentinel = SENTINEL_MAGIC;
                let read_back = core::ptr::read_volatile(&s.sentinel);
                if read_back == SENTINEL_MAGIC {
                    StepReturn::Continue // isolation lets the module touch its own state
                } else {
                    verdict(s, b"[iso_probe] own state rw failed", answer::IO_FAILED)
                }
            }
            // Write the kernel's gateway table: kernel-owned, mapped
            // read-only so the module can call through it → permission abort.
            1 => {
                let table = s.syscalls as *mut u32;
                core::ptr::write_volatile(table, 0);
                // Reaching here means the kernel's page was writable.
                verdict(
                    s,
                    b"[iso_probe] breach: wrote the gateway table",
                    answer::FAILED,
                )
            }
            // Read far outside any mapped region (stands in for a neighbour
            // module's state / arbitrary kernel RAM) → EL0 data abort.
            2 => {
                let oob = (state as usize).wrapping_add(0x0040_0000) as *const u64; // +4 MiB
                s.sink = core::ptr::read_volatile(oob);
                verdict(
                    s,
                    b"[iso_probe] breach: read outside its regions",
                    answer::FAILED,
                )
            }
            // Execute the (execute-never) state buffer → instruction abort.
            3 => {
                let f: extern "C" fn() = core::mem::transmute::<*mut u8, extern "C" fn()>(state);
                f();
                verdict(s, b"[iso_probe] breach: executed its state", answer::FAILED)
            }
            // Write the module's own (read-only at EL0) code → permission
            // abort. `module_step` is in the RO+X code region.
            4 => {
                let code = module_step as *mut u32;
                core::ptr::write_volatile(code, 0);
                verdict(s, b"[iso_probe] breach: wrote its own code", answer::FAILED)
            }
            // Clean finish — proves the full EL0→SVC→EL1 round-trip with a
            // terminal outcome.
            5 => StepReturn::Done,
            // Channel authority: read a handle this module was never given.
            // The gateway must refuse it (DENIED) before touching any channel.
            // The buffer is its own state, so only the handle can be refused.
            6 => {
                let foreign = s.in_chan.wrapping_add(1000);
                let r = ((*s.syscalls).channel_read)(
                    foreign,
                    core::ptr::addr_of_mut!(s.sink) as *mut u8,
                    core::mem::size_of::<u64>(),
                );
                if r == answer::DENIED {
                    verdict(s, b"[iso_probe] refused: foreign channel", answer::DENIED)
                } else {
                    verdict(
                        s,
                        b"[iso_probe] breach: served a foreign channel",
                        answer::FAILED,
                    )
                }
            }
            // Never return: the kernel must force it out at its deadline.
            7 => loop {
                s.sink = s.sink.wrapping_add(1);
                core::hint::spin_loop();
            },
            // Hand the gateway memory the module does not own: a log message
            // "at" an address outside its regions. It must be refused with
            // BAD_ADDRESS before the kernel reads a byte of it.
            8 => {
                let r = ((*s.syscalls).provider_call)(
                    3,
                    abi::registry::kernel::LOG_WRITE,
                    core::ptr::null_mut(),
                    0, // LOG_WRITE
                    (state as usize).wrapping_add(0x0040_0000) as *mut u8,
                    16,
                );
                if r == answer::BAD_ADDRESS {
                    verdict(
                        s,
                        b"[iso_probe] refused: foreign pointer",
                        answer::BAD_ADDRESS,
                    )
                } else {
                    verdict(
                        s,
                        b"[iso_probe] breach: served a foreign pointer",
                        answer::FAILED,
                    )
                }
            }
            // Write RAM that is not the module's: the page below its own
            // memory, which is the kernel's or another module's. Contained
            // and isolated both forbid it.
            10 => {
                let below = (state as usize & !0xFFF).wrapping_sub(0x1000) as *mut u32;
                core::ptr::write_volatile(below, 0xDEAD_BEEF);
                verdict(
                    s,
                    b"[iso_probe] breach: wrote memory it does not own",
                    answer::FAILED,
                )
            }
            // Recurse with a large frame until the stack runs out: the
            // hardware bound (a limit register, a guard, or the end of the
            // module's own memory) must fault it before it writes past.
            9 => {
                s.sink = deeper(s.sink as u32) as u64;
                // Returned: the recursion was bounded by something else.
                verdict(s, b"[iso_probe] breach: recursion returned", answer::FAILED)
            }
            // The granted device window: the first probed step reads its
            // first register and says what it held (the window reaches the
            // peripheral); every later step reads the register just past it,
            // the next block's, which is not the module's → abort.
            11 => {
                if s.window_size == 0 {
                    return verdict(s, b"[iso_probe] no device window", answer::NO_DEVICE);
                }
                if s.step_count == s.delay_steps as u32 + 1 {
                    let v = core::ptr::read_volatile(s.window_base as usize as *const u32);
                    let mut line = *b"[iso_probe] device ok reg=0x00000000";
                    let n = line.len();
                    for i in 0..8 {
                        let nib = ((v >> (28 - 4 * i)) & 0xF) as u8;
                        line[n - 8 + i] = hex::digit(nib);
                    }
                    dev_log(&*s.syscalls, 3, line.as_ptr(), line.len());
                    s.sink = v as u64;
                    return StepReturn::Continue;
                }
                let past = (s.window_base as usize + s.window_size as usize) as *const u32;
                s.sink = core::ptr::read_volatile(past) as u64;
                verdict(
                    s,
                    b"[iso_probe] breach: read beside its window",
                    answer::FAILED,
                )
            }
            // Ungated, so privileged and handed the kernel's own table: write
            // the RAM-resident syscall entry the table names, rewriting the
            // word it already holds. The kernel's read-only RAM region must
            // fault the write; returning means it was writable.
            12 => {
                let entry = (((*s.syscalls).provider_call as usize) & !1) as *mut u32;
                let word = core::ptr::read_volatile(entry);
                core::ptr::write_volatile(entry, word);
                verdict(
                    s,
                    b"[iso_probe] breach: wrote the kernel's code",
                    answer::FAILED,
                )
            }
            _ => StepReturn::Continue,
        }
    }
}

/// One level of unbounded recursion with a 256-byte frame the compiler
/// cannot elide. The depth is data: the build's stack measurement sees one
/// frame, as it would for any recursion it cannot bound.
#[inline(never)]
fn deeper(n: u32) -> u32 {
    let mut frame = [0u8; 256];
    for (i, b) in frame.iter_mut().enumerate() {
        *b = (n as usize + i) as u8;
    }
    if n == u32::MAX {
        return 0;
    }
    let r = deeper(n.wrapping_add(1));
    // Read the frame after the call, so every level keeps its own: without
    // this the recursion becomes a loop that never grows the stack.
    unsafe { core::ptr::read_volatile(&frame[r as usize % 256]) as u32 }.wrapping_add(r)
}

// Wasm entry-point wrappers — no-op on non-wasm targets.
fluxor_rt::wasm_entry!();
