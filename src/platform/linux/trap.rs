// ── A module's trap ─────────────────────────────────────────────────────────
//
// Modules run privileged in this process, so a module's panic trap (`brk`,
// `kernel_abi::trap`) is a SIGTRAP here, not a fault the kernel can attribute
// and recover from. What it can do is say which module and where, then end
// the process by the signal, as a kernel fault would: the location is read
// from the trapping context's x0-x3 against the stepping module's image.

use crate::kernel::exec::scheduler;
use crate::kernel::exec::step_guard::{self, ModuleTrap};
use crate::platform::linux::terminal_modes;
use std::fmt::Write as _;

pub(super) fn install_module_trap() {
    // SAFETY: the handler reads the context it is handed, writes a line to
    // stderr and re-raises; its pointer is valid for the process lifetime.
    // The sigaction is zeroed and then filled before use.
    unsafe {
        let mut sa: libc::sigaction = core::mem::zeroed();
        sa.sa_sigaction = trap_signal_handler as usize;
        sa.sa_flags = libc::SA_SIGINFO;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTRAP, &sa, core::ptr::null_mut());
    }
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
        match (trap, located) {
            (Some(_), Some((file, l, c))) => {
                let _ = write!(line, "[trap] module {module} panic at {file}:{l}:{c}");
            }
            (Some(_), None) => {
                let _ = write!(line, "[trap] module {module} panic at pc=0x{pc:x}");
                if in_code {
                    let _ = write!(line, " (image offset 0x{:x})", pc - code_base);
                }
                if lr >= code_base && lr < code_base + code_size {
                    let _ = write!(line, " from image offset 0x{:x}", lr - code_base);
                }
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
