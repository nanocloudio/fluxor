// WASM module entry-point wrappers.
//
// Each module's `mod.rs` ends with
//
//     fluxor_rt::wasm_entry!();
//
// after `fluxor_rt::module_facts!` and its `module_init`, `module_new`,
// and `module_step` with the standard PIC signatures. On non-wasm
// targets it expands to nothing.
//
// On `target_arch = "wasm32"` it emits two exports the wasm kernel
// calls via `host_invoke_module`:
//
//   `module_init_wasm(in_chan, out_chan, ctrl_chan, arena_size) -> i32`
//      Initialises the per-module heap (state + arena + slack), pulls
//      the per-instance params blob via `MODULE_INSTANCE_PARAMS`,
//      allocates state, and calls the module's own `module_init` and
//      `module_new` with `&WASM_SYSCALLS` as the syscall table.
//      Returns 0 on success or a negative answer; the kernel skips
//      the module on failure.
//
//      The four args arrive as i32 LE in the kernel-side args blob.
//      `in_chan` / `out_chan` / `ctrl_chan` are the module's slot-0
//      ports (or -1 when undeclared); modules with extra ports look
//      them up inside their own `module_new` via `dev_channel_port`.
//      `arena_size` is the kernel's figure for the instance when it has
//      one (non-zero); otherwise the module's own `MODULE_ARENA_BYTES`
//      from `module_facts!`, as a wasm payload carries no symbols for
//      the packer to read the figure from.
//
//   `module_step_wasm() -> i32`
//      Reads the state pointer stashed by `module_init_wasm` and
//      delegates to the module's `module_step`.
//
// A module that provides a contract ends with
//
//     fluxor_rt::wasm_entry!(dispatch: my_dispatch);
//
// naming its `module_provider_dispatch` function (at the crate root), and
// gets two more exports, through which the host calls it on a consumer's
// behalf:
//
//   `module_dispatch_scratch_wasm(len) -> ptr`
//      A region of `len` bytes in the module's own memory the host copies
//      a call's `arg` and `data` spans into (and back out of); the same
//      region every call, extended in place when a call needs more. Null
//      when the memory cannot grow, or while a dispatch is running (its
//      spans live in the region).
//
//   `module_provider_dispatch_wasm(handle, op, arg, arg_len, data, data_len) -> i32`
//      The dispatch on the module's state, with spans in its own memory.
//      A call that arrives while one is running (a provider whose dispatch
//      calls, through the kernel, back into itself) is refused with BUSY:
//      its spans would overwrite the running call's.

#[macro_export]
macro_rules! wasm_entry {
    () => {
        $crate::wasm_entry!(@entry {});
    };
    (dispatch: $dispatch:ident) => {
        $crate::wasm_entry!(@entry {
            static mut SCRATCH: *mut u8 = core::ptr::null_mut();
            static mut SCRATCH_CAP: usize = 0;
            static mut DISPATCHING: bool = false;

            /// The scratch region, at least `len` bytes. The region is the
            /// module's last pages: a larger call grows the memory by what it
            /// lacks, and the region extends in place. Only when something
            /// else has grown the memory since does a larger call take fresh
            /// pages, to which the region moves.
            #[no_mangle]
            pub extern "C" fn module_dispatch_scratch_wasm(len: u32) -> *mut u8 {
                let page = $crate::WASM_PAGE_BYTES;
                let len = len as usize;
                unsafe {
                    if DISPATCHING {
                        return core::ptr::null_mut();
                    }
                    if len <= SCRATCH_CAP {
                        return SCRATCH;
                    }
                    let end = core::arch::wasm32::memory_size(0) * page;
                    let at_end = !SCRATCH.is_null() && SCRATCH as usize + SCRATCH_CAP == end;
                    let need = if at_end { len - SCRATCH_CAP } else { len };
                    let pages = need.div_ceil(page);
                    let prev = core::arch::wasm32::memory_grow(0, pages);
                    if prev == usize::MAX {
                        return core::ptr::null_mut();
                    }
                    if !at_end {
                        SCRATCH = (prev * page) as *mut u8;
                        SCRATCH_CAP = 0;
                    }
                    SCRATCH_CAP += pages * page;
                    SCRATCH
                }
            }

            #[no_mangle]
            pub extern "C" fn module_provider_dispatch_wasm(
                handle: i32,
                op: u32,
                arg: *mut u8,
                arg_len: usize,
                data: *mut u8,
                data_len: usize,
            ) -> i32 {
                let state = unsafe { STATE_PTR };
                if state.is_null() {
                    return $crate::abi::registry::answer::INVALID;
                }
                unsafe {
                    if DISPATCHING {
                        return $crate::abi::registry::answer::BUSY;
                    }
                    DISPATCHING = true;
                    let rc = super::$dispatch(state, handle, op, arg, arg_len, data, data_len);
                    DISPATCHING = false;
                    rc
                }
            }
        });
    };
    (@entry { $($extra:tt)* }) => {
        #[cfg(target_arch = "wasm32")]
        mod __wasm_entry {
            // Module handler signatures (PIC ABI):
            //   module_init(syscalls: *const c_void)
            //   module_new(in_chan, out_chan, ctrl_chan,
            //              params, params_len, state, state_size, syscalls) -> i32
            //   module_step(state: *mut u8) -> StepReturn
            //
            // The state struct stashes the `syscalls` pointer at `module_new`
            // time, so `module_step` only needs the state pointer.
            use super::{
                module_init, module_new, module_step, MODULE_ARENA_BYTES, MODULE_STATE_BYTES,
            };
            use $crate::abi::SyscallTable;
            use $crate::{wasm_heap_init, WASM_SYSCALLS};

            const OP_MODULE_INSTANCE_PARAMS: u32 =
                $crate::abi::registry::kernel::MODULE_INSTANCE_PARAMS;

            static mut STATE_PTR: *mut u8 = core::ptr::null_mut();

            #[no_mangle]
            pub extern "C" fn module_init_wasm(
                in_chan: i32,
                out_chan: i32,
                ctrl_chan: i32,
                arena_size: u32,
            ) -> i32 {
                // Rust 2024: taking a shared reference to a non-`UnsafeCell`
                // static is safe; the surrounding `unsafe fn` calls below
                // are what actually need the unsafe scope.
                let sys: &SyscallTable = &WASM_SYSCALLS;

                // Module handlers vary between `u32` and `usize` returns and
                // between `*mut u8` / `*mut c_void` state pointers. Both
                // shapes are raw-pointer-equivalent at the wasm32 ABI level,
                // so each call below transmutes through a fn-pointer of the
                // canonical shape.
                let state_size = MODULE_STATE_BYTES;

                unsafe {
                    wasm_heap_init(
                        state_size,
                        if arena_size != 0 {
                            arena_size as usize
                        } else {
                            MODULE_ARENA_BYTES
                        },
                    );
                }

                // Two-phase params fetch: size query with `arg=null`, then
                // pull into the buffer. MODULE_INSTANCE_PARAMS is dispatched
                // through `handle_core_primitive`, so it goes through
                // `provider_call` rather than the read-only query path.
                let params_size = unsafe {
                    (sys.provider_call)(
                        -1,
                        OP_MODULE_INSTANCE_PARAMS,
                        core::ptr::null_mut(),
                        0,
                        core::ptr::null_mut(),
                        0,
                    )
                };
                let (params_ptr, params_len): (*const u8, usize) = if params_size > 0 {
                    let n = params_size as usize;
                    let buf = unsafe { (sys.heap_alloc)(params_size as u32) };
                    if buf.is_null() {
                        return $crate::abi::answer::NO_MEMORY;
                    }
                    let got = unsafe {
                        (sys.provider_call)(
                            -1,
                            OP_MODULE_INSTANCE_PARAMS,
                            core::ptr::null_mut(),
                            0,
                            buf,
                            n,
                        )
                    };
                    if got < 0 || (got as usize) != n {
                        return $crate::abi::answer::IO_FAILED;
                    }
                    (buf as *const u8, n)
                } else {
                    (core::ptr::null(), 0)
                };

                let state = unsafe { (sys.heap_alloc)(state_size as u32) };
                if state.is_null() {
                    return $crate::abi::answer::NO_MEMORY;
                }

                let sys_void = sys as *const SyscallTable as *const core::ffi::c_void;
                unsafe {
                    let f: extern "C" fn(*const core::ffi::c_void) =
                        core::mem::transmute(module_init as *const ());
                    f(sys_void);
                }
                let r = unsafe {
                    let f: extern "C" fn(
                        i32,
                        i32,
                        i32,
                        *const u8,
                        usize,
                        *mut core::ffi::c_void,
                        usize,
                        *const core::ffi::c_void,
                    ) -> i32 = core::mem::transmute(module_new as *const ());
                    f(
                        in_chan,
                        out_chan,
                        ctrl_chan,
                        params_ptr,
                        params_len,
                        state as *mut core::ffi::c_void,
                        state_size,
                        sys_void,
                    )
                };
                if r != 0 {
                    return r;
                }

                unsafe {
                    STATE_PTR = state;
                }
                0
            }

            #[no_mangle]
            pub extern "C" fn module_step_wasm() -> i32 {
                let state = unsafe { STATE_PTR };
                if state.is_null() {
                    return $crate::abi::answer::INVALID;
                }
                let f: extern "C" fn(*mut core::ffi::c_void) -> $crate::StepReturn =
                    unsafe { core::mem::transmute(module_step as *const ()) };
                f(state as *mut core::ffi::c_void).raw()
            }

            $($extra)*
        }
    };
}
