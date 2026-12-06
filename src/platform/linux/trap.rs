// ── A module's trap ─────────────────────────────────────────────────────────
//
// Modules run privileged in this process, so a module's panic trap (`brk`,
// `kernel_abi::trap`) is a SIGTRAP here. The scheduler enters every module
// entry through [`enter`], the Linux analogue of RP's exception return: the
// handler, finding the pc inside the stepping module's code and the
// instruction one of the module's own traps, records the panic with its
// location (`step_guard::record_panic`, read from the trapping context's
// x0-x3 against the module's image) and unwinds to the step boundary, where
// the scheduler takes it as the module's fault under its own policy. A
// SIGTRAP taken anywhere else — outside module code, or outside an entry —
// is the process's: it is named and the process ends by the signal, as a
// kernel fault would.
//
// Why the unwind is sound: the kernel holds no state of a step across the
// module entry. Everything between the `sigsetjmp` and the trap is the
// module's own frames and the entry's `extern "C"` call into them; nothing
// the jump skips has a destructor, and every guard the scheduler keeps
// around a step (the armed deadline, the current module, the step flag) is
// settled by the scheduler after `enter` returns, as it is after a step
// that returns. The signal mask needs no saving: the handler is installed
// `SA_NODEFER` with an empty mask, so the mask at the jump is the mask at
// the entry, and `sigsetjmp` never has to ask the kernel for it.

use crate::arch::atomic::{AtomicBool, Ordering};
use crate::kernel::exec::scheduler;
use crate::kernel::exec::step_guard::{self, ModuleTrap, PanicSite};
use crate::platform::linux::terminal_modes;
use core::cell::UnsafeCell;
use std::fmt::Write as _;

/// Install the SIGTRAP handler. Once, before the first module entry.
pub fn install_module_trap() {
    // SAFETY: the handler reads the context it is handed, writes statics the
    // scheduler reads at the step boundary and either jumps to `enter` or
    // re-raises; its pointer is valid for the process lifetime. The
    // sigaction is zeroed and then filled before use.
    unsafe {
        let mut sa: libc::sigaction = core::mem::zeroed();
        sa.sa_sigaction = trap_signal_handler as usize;
        sa.sa_flags = libc::SA_SIGINFO | libc::SA_NODEFER;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTRAP, &sa, core::ptr::null_mut());
    }
}

// glibc's `sigsetjmp` is a macro over `__sigsetjmp`; `siglongjmp` is a
// function. The buffer is sized past glibc's `sigjmp_buf` on every Linux
// architecture (aarch64: 22 words of registers, the saved-mask flag and a
// 128-byte signal set, 312 bytes).
unsafe extern "C" {
    fn __sigsetjmp(env: *mut JmpBuf, savemask: libc::c_int) -> libc::c_int;
    fn siglongjmp(env: *mut JmpBuf, val: libc::c_int) -> !;
}

#[repr(C, align(16))]
struct JmpBuf([u64; 64]);

struct Seam {
    env: UnsafeCell<JmpBuf>,
    /// Whether a module entry is on the stack above `env`.
    armed: AtomicBool,
}

// SAFETY: the scheduler steps modules on one thread; the handler runs on that
// thread, inside the entry.
unsafe impl Sync for Seam {}

static SEAM: Seam = Seam {
    env: UnsafeCell::new(JmpBuf([0; 64])),
    armed: AtomicBool::new(false),
};

/// The frame `siglongjmp` returns into. Its only locals are the parameter,
/// which the second return does not read, so nothing is read after the jump
/// that the jump may have left stale.
#[inline(never)]
pub fn guarded(run: &mut dyn FnMut()) -> bool {
    // SAFETY: `env` is this thread's seam, armed only while this frame is
    // live; the handler jumps into it only while it is armed. The entry it
    // runs is a module's `extern "C"` call: no frame the jump skips drops
    // anything.
    unsafe {
        if __sigsetjmp(SEAM.env.get(), 0) != 0 {
            SEAM.armed.store(false, Ordering::Release);
            return false;
        }
        SEAM.armed.store(true, Ordering::Release);
        run();
        SEAM.armed.store(false, Ordering::Release);
    }
    true
}

/// `brk #imm` as encoded: the immediate sits in bits 5..21.
fn brk_immediate(insn: u32) -> Option<u16> {
    (insn & 0xFFE0_001F == 0xD420_0000).then_some(((insn >> 5) & 0xFFFF) as u16)
}

extern "C" fn trap_signal_handler(sig: i32, _info: *mut libc::siginfo_t, ctx: *mut libc::c_void) {
    let mut line = heapless_line();
    let module = scheduler::current_module_index();
    let (code_base, code_size) = scheduler::module_code_region(module);
    let code_size = code_size as usize;
    if ctx.is_null() {
        let _ = write!(line, "[trap] module {module} panic");
    } else {
        // SAFETY: the kernel passes a valid ucontext to an SA_SIGINFO
        // handler, and it is non-null here.
        let mc = unsafe { &(*(ctx as *const libc::ucontext_t)).uc_mcontext };
        let pc = mc.pc as usize;
        let in_code = code_size != 0 && pc >= code_base && pc + 4 <= code_base + code_size;
        let insn = if in_code {
            // SAFETY: inside the module's mapped code (checked).
            unsafe { core::ptr::read_volatile(pc as *const u32) }
        } else {
            0
        };
        let trap = brk_immediate(insn).and_then(ModuleTrap::from_immediate);
        let regs = [mc.regs[0], mc.regs[1], mc.regs[2], mc.regs[3]];
        let lr = mc.regs[30] as usize;
        let located = match trap {
            // SAFETY: the module's code is mapped for the life of the process.
            Some(ModuleTrap::Panic) => unsafe {
                step_guard::panic_location(regs, code_base, code_size)
            },
            _ => None,
        };
        if trap.is_some() && SEAM.armed.load(Ordering::Acquire) {
            // The module's own trap, inside an entry: its fault, taken at
            // the step boundary.
            step_guard::record_panic(module, PanicSite::from_location(located));
            SEAM.armed.store(false, Ordering::Release);
            // SAFETY: the seam is armed, so `guarded`'s frame is live below
            // this handler on the same thread; see the module comment.
            unsafe { siglongjmp(SEAM.env.get(), 1) }
        }
        match (trap, located) {
            (Some(_), Some((file, l, c))) => {
                let _ = write!(
                    line,
                    "[trap] module {module} panic at {file}:{l}:{c} outside a module entry"
                );
            }
            (Some(_), None) => {
                let _ = write!(line, "[trap] module {module} panic at pc=0x{pc:x}");
                if in_code {
                    let _ = write!(line, " (image offset 0x{:x})", pc - code_base);
                }
                if lr >= code_base && lr < code_base + code_size {
                    let _ = write!(line, " from image offset 0x{:x}", lr - code_base);
                }
                let _ = write!(line, " outside a module entry");
            }
            (None, _) => {
                let _ = write!(
                    line,
                    "[trap] SIGTRAP at pc=0x{pc:x} while module {module} stepped"
                );
            }
        }
    }
    let _ = writeln!(line);
    // SAFETY: a plain write of a stack buffer to stderr.
    unsafe {
        libc::write(2, line.buf.as_ptr().cast(), line.len);
    }
    terminal_modes::restore();
    crate::platform::linux::host_lane::stop_all();
    // SAFETY: plain libc calls with the signal number the handler received;
    // the default action ends the process with its core.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// A line formatted on the stack: a signal handler allocates nothing.
struct Line {
    buf: [u8; 768],
    len: usize,
}

fn heapless_line() -> Line {
    Line {
        buf: [0; 768],
        len: 0,
    }
}

impl core::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let room = self.buf.len() - self.len;
        let n = s.len().min(room);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}
