//! proc_probe — runs its argv as one host command through the node's
//! command runner (`host_process::PROC_SPAWN`), copies what the command
//! prints to stdout, and exits with the command's exit code; a refused
//! spawn prints `proc_probe: refused rc=<answer>` and exits 126.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use abi::platform::linux::host_process::{PROC_CLOSE, PROC_READ, PROC_SPAWN, PROC_STATUS};

const PORT_OUTPUT: u8 = 1;
const ARGV_CAP: usize = 512;
const CHUNK: usize = 512;
/// Milliseconds to wait for argv before running with none.
const ARGV_WAIT_MS: u32 = 2000;
/// The exit code of a spawn the node refused.
const EXIT_REFUSED: i32 = 126;
/// The exit code reported when the process's status could not be read.
const UNKNOWN_EXIT: i32 = -1;

const PHASE_ARGS: u8 = 0;
const PHASE_RUN: u8 = 1;
const PHASE_DONE: u8 = 2;

#[repr(C)]
struct State {
    syscalls: *const SyscallTable,
    args_chan: i32,
    stdout_chan: i32,
    exit_chan: i32,
    process: i32,
    /// The clock, in ms, at the first step, while argv is awaited.
    wait_from_ms: u32,
    phase: u8,
    /// Whether `wait_from_ms` is set.
    waited_once: u8,
    _pad: [u8; 2],
    /// Output read from the command and not yet written to stdout.
    pending: [u8; CHUNK],
    pending_len: usize,
    pending_sent: usize,
}

unsafe fn call(sys: &SyscallTable, handle: i32, op: u32, arg: &mut [u8], data: &mut [u8]) -> i32 {
    let ptr = |s: &mut [u8]| {
        if s.is_empty() {
            core::ptr::null_mut()
        } else {
            s.as_mut_ptr()
        }
    };
    (sys.provider_call)(handle, op, ptr(arg), arg.len(), ptr(data), data.len())
}

unsafe fn finish(sys: &SyscallTable, state: &mut State, code: i32) -> StepReturn {
    if state.process >= 0 {
        let _ = call(sys, state.process, PROC_CLOSE, &mut [], &mut []);
        state.process = -1;
    }
    if state.exit_chan < 0 {
        state.exit_chan = dev_channel_port(sys, PORT_OUTPUT, 1);
    }
    if state.exit_chan >= 0 {
        let bytes = code.to_le_bytes();
        let _ = (sys.channel_write)(state.exit_chan, bytes.as_ptr(), bytes.len());
    }
    state.phase = PHASE_DONE;
    StepReturn::Done
}

/// `rc` in decimal, into `out`; the digits written.
fn decimal(mut rc: i32, out: &mut [u8; 12]) -> usize {
    let negative = rc < 0;
    let mut digits = [0u8; 11];
    let mut n = 0;
    loop {
        digits[n] = b'0' + (rc % 10).unsigned_abs() as u8;
        n += 1;
        rc /= 10;
        if rc == 0 {
            break;
        }
    }
    let mut len = 0;
    if negative {
        out[0] = b'-';
        len = 1;
    }
    while n > 0 {
        n -= 1;
        out[len] = digits[n];
        len += 1;
    }
    len
}

/// Start the command `argv` names: its NUL-separated words, joined by
/// spaces.
unsafe fn start(sys: &SyscallTable, state: &mut State, argv: &[u8]) -> StepReturn {
    let mut line = [0u8; ARGV_CAP];
    let mut len = 0;
    for word in argv.split(|b| *b == 0).filter(|w| !w.is_empty()) {
        if len > 0 {
            line[len] = b' ';
            len += 1;
        }
        line[len..len + word.len()].copy_from_slice(word);
        len += word.len();
    }
    let rc = call(sys, -1, PROC_SPAWN, &mut [], &mut line[..len]);
    if rc < 0 {
        let mut number = [0u8; 12];
        let digits = decimal(rc, &mut number);
        let prefix = b"proc_probe: refused rc=";
        let mut msg = [0u8; 40];
        msg[..prefix.len()].copy_from_slice(prefix);
        msg[prefix.len()..prefix.len() + digits].copy_from_slice(&number[..digits]);
        msg[prefix.len() + digits] = b'\n';
        let msg_len = prefix.len() + digits + 1;
        let _ = (sys.channel_write)(state.stdout_chan, msg.as_ptr(), msg_len);
        return finish(sys, state, EXIT_REFUSED);
    }
    state.process = rc;
    state.phase = PHASE_RUN;
    dev_wake_self(sys);
    StepReturn::Continue
}

/// Copy the command's output to stdout; finish with its exit code once it
/// has ended and everything it printed is written.
unsafe fn run(sys: &SyscallTable, state: &mut State) -> StepReturn {
    loop {
        if state.pending_sent < state.pending_len {
            let rest = &state.pending[state.pending_sent..state.pending_len];
            let wrote = (sys.channel_write)(state.stdout_chan, rest.as_ptr(), rest.len());
            if wrote <= 0 {
                return StepReturn::Continue;
            }
            state.pending_sent += wrote as usize;
            continue;
        }
        let read = call(sys, state.process, PROC_READ, &mut state.pending, &mut []);
        if read <= 0 {
            break;
        }
        state.pending_len = read as usize;
        state.pending_sent = 0;
    }
    let mut code = [0u8; 4];
    let running = call(sys, state.process, PROC_STATUS, &mut code, &mut []);
    if running == abi::answer::IN_PROGRESS {
        // The command runner wakes this module at the command's next
        // output, its output's end or its exit.
        return StepReturn::Continue;
    }
    let code = if running == 0 {
        i32::from_le_bytes(code)
    } else {
        UNKNOWN_EXIT
    };
    finish(sys, state, code)
}

fluxor_rt::module_facts! { state: State }

#[no_mangle]
#[link_section = ".text.module_new"]
pub extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    _params: *const u8,
    _params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        if state.is_null() || syscalls.is_null() {
            return abi::answer::INVALID;
        }
        if state_size < core::mem::size_of::<State>() {
            return abi::answer::NO_MEMORY;
        }
        let state = state as *mut State;
        core::ptr::write_bytes(state, 0, 1);
        let state = &mut *state;
        state.syscalls = syscalls as *const SyscallTable;
        state.args_chan = in_chan;
        state.stdout_chan = out_chan;
        state.exit_chan = -1;
        state.process = -1;
        state.phase = PHASE_ARGS;
        0
    }
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        if state.is_null() {
            return StepReturn::Done;
        }
        let state = &mut *(state as *mut State);
        let Some(sys) = state.syscalls.as_ref() else {
            return StepReturn::Done;
        };
        match state.phase {
            PHASE_ARGS => {
                let mut argv = [0u8; ARGV_CAP];
                let read = (sys.channel_read)(state.args_chan, argv.as_mut_ptr(), argv.len());
                if read <= 0 {
                    // argv arriving wakes it; the clock owes the give-up.
                    let now = dev_millis(sys) as u32;
                    if state.waited_once == 0 {
                        state.waited_once = 1;
                        state.wait_from_ms = now;
                    }
                    let waited = now.wrapping_sub(state.wait_from_ms);
                    if waited < ARGV_WAIT_MS {
                        dev_wake_in(sys, (ARGV_WAIT_MS - waited) * 1000);
                        return StepReturn::Continue;
                    }
                }
                let len = if read > 0 { read as usize } else { 0 };
                start(sys, state, &argv[..len])
            }
            PHASE_RUN => run(sys, state),
            _ => StepReturn::Done,
        }
    }
}

fluxor_rt::wasm_entry!();
