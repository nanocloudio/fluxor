// The body of the `const_table_*` fixtures: one table of constants, close to
// the most one module may hold, read back whole on the first step. The
// including module defines `NAME`, the tag its line carries, and `SEED`, which
// makes its constants its own.

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

/// Words in the table: 960 KiB of the 1 MiB one module's code may be.
const WORDS: usize = 960 * 1024 / 8;

/// The word after `w`: Knuth's 64-bit linear congruential step, so no run of
/// the table repeats another.
const fn after(w: u64) -> u64 {
    w.wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407)
}

const fn table() -> [u64; WORDS] {
    let mut t = [0; WORDS];
    let mut w = SEED;
    let mut i = 0;
    while i < WORDS {
        w = after(w);
        t[i] = w;
        i += 1;
    }
    t
}

static TABLE: [u64; WORDS] = table();

/// The first word that is not what the build put there, `None` for a table
/// that arrived whole.
fn differs() -> Option<usize> {
    let mut w = SEED;
    for (i, at) in TABLE.iter().enumerate() {
        w = after(w);
        // SAFETY: a word of the static, read as memory holds it rather than
        // as the compiler knows it.
        if unsafe { core::ptr::read_volatile(at) } != w {
            return Some(i);
        }
    }
    None
}

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
}

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table.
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
    if syscalls.is_null() || state.is_null() || state_size < core::mem::size_of::<State>() {
        return abi::answer::INVALID;
    }
    let s = State {
        syscalls: syscalls.cast(),
    };
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes.
    unsafe { core::ptr::write(state.cast(), s) };
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its duration.
    let s = unsafe { &*state.cast::<State>() };
    let mut line = [0u8; 64];
    let mut n = 0;
    put(&mut line, &mut n, NAME);
    match differs() {
        None => {
            put_dec(&mut line, &mut n, core::mem::size_of_val(&TABLE));
            put(&mut line, &mut n, b" bytes of constants read back");
        }
        Some(i) => {
            put(&mut line, &mut n, b"differs at word ");
            put_dec(&mut line, &mut n, i);
        }
    }
    // SAFETY: the syscall table the kernel handed `module_new`, and a line
    // of `n` bytes.
    unsafe { dev_log(&*s.syscalls, 3, line.as_ptr(), n) };
    StepReturn::Done
}

fn put(line: &mut [u8], n: &mut usize, b: &[u8]) {
    for &c in b {
        if let Some(at) = line.get_mut(*n) {
            *at = c;
            *n += 1;
        }
    }
}

fn put_dec(line: &mut [u8], n: &mut usize, v: usize) {
    if v >= 10 {
        put_dec(line, n, v / 10);
    }
    put(line, n, &[b'0' + (v % 10) as u8]);
}

fluxor_rt::wasm_entry!();
