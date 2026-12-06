//! switch_probe — dense `match`es returning literals and function pointers,
//! built at `opt_level = "z"`.
//!
//! Each `match` is dense enough that, built for size, LLVM would turn it
//! into a lookup table of the arms' addresses — a `&str`'s pointer, a `fn`'s
//! — in `.rodata`, which a module image cannot carry. The build keeps the
//! switch a switch. The step takes every arm through an index read from
//! module state (so nothing folds), sums what each arm answers, and compares
//! with the sums the same arms give at compile time.

#![no_std]

use core::ffi::c_void;
use core::hint::black_box;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

/// A `&'static str` an arm: dense, so a lookup table of string pointers is
/// what the optimiser would build.
const fn name(i: u8) -> &'static str {
    match i {
        0 => "zero",
        1 => "one",
        2 => "two",
        3 => "three",
        4 => "four",
        5 => "five",
        6 => "six",
        7 => "seven",
        8 => "eight",
        9 => "nine",
        10 => "ten",
        11 => "eleven",
        12 => "twelve",
        13 => "thirteen",
        14 => "fourteen",
        _ => "many",
    }
}

const fn f0(x: u32) -> u32 {
    x.wrapping_add(1)
}
const fn f1(x: u32) -> u32 {
    x.wrapping_mul(3)
}
const fn f2(x: u32) -> u32 {
    x ^ 0x55
}
const fn f3(x: u32) -> u32 {
    x >> 1
}
const fn f4(x: u32) -> u32 {
    x << 2
}
const fn f5(x: u32) -> u32 {
    !x
}
const fn f6(x: u32) -> u32 {
    x.rotate_left(5)
}
const fn f7(x: u32) -> u32 {
    x.wrapping_sub(9)
}

/// A function pointer an arm: the table LLVM would build holds code
/// addresses.
fn op(i: u8) -> fn(u32) -> u32 {
    match i {
        0 => f0,
        1 => f1,
        2 => f2,
        3 => f3,
        4 => f4,
        5 => f5,
        6 => f6,
        _ => f7,
    }
}

/// The arms of `op`, taken at compile time.
const fn op_const(i: u8, x: u32) -> u32 {
    match i {
        0 => f0(x),
        1 => f1(x),
        2 => f2(x),
        3 => f3(x),
        4 => f4(x),
        5 => f5(x),
        6 => f6(x),
        _ => f7(x),
    }
}

const ARMS: u8 = 16;

/// Every name's bytes folded into one sum, at compile time.
const fn names_sum() -> u32 {
    let mut s = 0u32;
    let mut i = 0;
    while i < ARMS {
        let n = name(i).as_bytes();
        let mut j = 0;
        while j < n.len() {
            s = s.wrapping_mul(31).wrapping_add(n[j] as u32);
            j += 1;
        }
        i += 1;
    }
    s
}

/// Every op applied to its index, folded into one sum, at compile time.
const fn ops_sum() -> u32 {
    let mut s = 0u32;
    let mut i = 0;
    while i < ARMS {
        s = s
            .wrapping_mul(31)
            .wrapping_add(op_const(i, 0x1234_5678 ^ i as u32));
        i += 1;
    }
    s
}

const WANT_NAMES: u32 = names_sum();
const WANT_OPS: u32 = ops_sum();

/// The same sums at run time, through indices the optimiser cannot see.
fn read_names(first: u8) -> u32 {
    let mut s = 0u32;
    let mut i = first;
    while i < ARMS {
        for &b in black_box(name(black_box(i))).as_bytes() {
            s = s.wrapping_mul(31).wrapping_add(u32::from(b));
        }
        i += 1;
    }
    s
}

fn read_ops(first: u8) -> u32 {
    let mut s = 0u32;
    let mut i = first;
    while i < ARMS {
        let f = black_box(op(black_box(i)));
        s = s
            .wrapping_mul(31)
            .wrapping_add(f(0x1234_5678 ^ u32::from(i)));
        i += 1;
    }
    s
}

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    /// The first arm taken: 0, read from state so the walk starts at a
    /// value the compiler does not know.
    first: u8,
    done: u8,
}

unsafe fn say(s: &State, m: &[u8]) {
    dev_log(&*s.syscalls, 3, m.as_ptr(), m.len());
}

unsafe fn line(s: &State, head: &[u8], what: &[u8], sum: u32) {
    let mut buf = [0u8; 64];
    let mut n = 0;
    for part in [b"[switch_probe] " as &[u8], head, b" ", what, b" "] {
        for &b in part {
            if let Some(slot) = buf.get_mut(n) {
                *slot = b;
                n += 1;
            }
        }
    }
    if n + 10 <= buf.len() {
        n += fmt_u32_raw(buf.as_mut_ptr().add(n), sum);
    }
    say(s, &buf[..n]);
}

unsafe fn check(s: &State, what: &[u8], got: u32, want: u32) -> bool {
    line(s, if got == want { b"ok" } else { b"BAD" }, what, got);
    got == want
}

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    _out_chan: i32,
    _ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if state.is_null() || syscalls.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<State>() {
        return abi::answer::NO_MEMORY;
    }
    unsafe {
        core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
        let s = &mut *(state as *mut State);
        s.syscalls = syscalls as *const SyscallTable;
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        if state.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }
        let s = &mut *(state as *mut State);
        if s.syscalls.is_null() || s.done != 0 {
            return StepReturn::Continue;
        }
        s.done = 1;
        let first = black_box(s.first);
        let names = check(s, b"names", read_names(first), WANT_NAMES);
        let ops = check(s, b"ops", read_ops(first), WANT_OPS);
        if names && ops {
            say(s, b"[switch_probe] done");
        }
        StepReturn::Continue
    }
}

fluxor_rt::wasm_entry!();
