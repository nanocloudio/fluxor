//! wasm_browser_websocket: a WebSocket client. Connects to
//! a configured URL via the host shim and tunnels raw bytes between
//! the input/output channels and the WS.
//!
//! ## Backpressure (lossless under steady-state)
//!
//! Each direction owns a per-instance retry buffer. When the
//! downstream surface (host WS queue on TX, `out_chan` on RX) accepts
//! less than offered, the unsent tail stays in the retry buffer and
//! drains first on the next step. New input is only pulled when the
//! retry buffer is empty. No bytes are dropped under back-pressure.
//!
//! Caveats:
//!   - The retry buffers are fixed-size. While the downstream stays
//!     blocked the buffer fills and `step()` returns without reading
//!     new input; upstream channel back-pressure applies normally.
//!   - The WS handle opens asynchronously. Until `opened`, neither
//!     direction makes progress; this is the normal
//!     connection-pending state.
//!
//! ## Failure
//!
//! A socket that cannot be opened (an empty or malformed URL), is refused,
//! fails, or closes ends the byte stream: every received message is
//! delivered first, then the step fails with the host's answer, so the
//! module faults and the graph's fault policy (restart after its backoff,
//! or stop) decides whether a new connection is made. Bytes still queued
//! for sending are lost with the connection.
//!
//! Host binding (`wasm_browser_websocket` in `host_shims.js`):
//! `host_ws_open(url, url_len)` opens the socket and answers a handle;
//! `host_ws_send(handle, data, len)` sends one binary message and answers
//! the bytes accepted (0 before the socket is open); `host_ws_recv(handle,
//! buf, len)` copies the oldest received message and answers its length, 0
//! when none is waiting, `NOT_CONNECTED` once the socket has ended and
//! every message has been taken. The host wakes the module when the socket
//! opens, a message arrives, or the socket ends.

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;

extern "C" {
    /// Open a WebSocket to `url_ptr[..url_len]` (URL is a UTF-8 string
    /// in the module's memory). Returns a non-negative socket handle on
    /// success or negative answer. The shim opens the connection
    /// asynchronously — `host_ws_send` / `host_ws_recv` may return
    /// 0 / pending until the handshake completes.
    fn host_ws_open(url_ptr: *const u8, url_len: usize) -> i32;

    /// Send bytes on the WebSocket as a single binary message. The
    /// shim copies the bytes into a fresh `Uint8Array` and calls
    /// `socket.send`. Returns the number of bytes accepted, 0 if the
    /// socket isn't ready, or negative on error.
    fn host_ws_send(handle: i32, data: *const u8, len: usize) -> i32;

    /// Receive the oldest pending message from the WebSocket into
    /// `buf`. Returns the number of bytes written, 0 if the queue
    /// is empty, or `NOT_CONNECTED` once the socket has ended and the
    /// queue is empty.
    fn host_ws_recv(handle: i32, buf: *mut u8, len: usize) -> i32;
}

const TX_BUF_BYTES: usize = 4096;
const RX_BUF_BYTES: usize = 4096;
const URL_BUF_BYTES: usize = 256;

#[repr(C)]
struct WsState {
    pub syscalls: *const SyscallTable,
    pub in_chan: i32,
    pub out_chan: i32,
    pub handle: i32,
    pub url_len: u32,
    pub url: [u8; URL_BUF_BYTES],
    /// TX retry buffer: bytes pulled from `in_chan` but not yet
    /// accepted by `host_ws_send`. The first `tx_pending_len` bytes
    /// of `tx` are queued for the next send attempt; further input
    /// reads are gated until this drains.
    pub tx: [u8; TX_BUF_BYTES],
    pub tx_pending_len: usize,
    /// RX retry buffer: bytes pulled from `host_ws_recv` but not yet
    /// accepted by `out_chan`. Same gating semantics.
    pub rx: [u8; RX_BUF_BYTES],
    pub rx_pending_len: usize,
    pub opened: bool,
}

/// Shift-compact the leading `consumed` bytes out of `buf[..len]`.
/// Returns the new length.
unsafe fn shift_consume(buf: *mut u8, len: usize, consumed: usize) -> usize {
    if consumed == 0 || consumed > len {
        return len;
    }
    let remaining = len - consumed;
    if remaining > 0 {
        core::ptr::copy(buf.add(consumed), buf, remaining);
    }
    remaining
}

mod params_def {
    use super::WsState;
    use super::URL_BUF_BYTES;

    fluxor_rt::define_params! {
        WsState;

        1, url, str, 0, max 255
            => |s, d, len| {
                let n = len.min(URL_BUF_BYTES);
                for i in 0..n { s.url[i] = *d.add(i); }
                s.url_len = n as u32;
            };
    }
}

fluxor_rt::module_facts! { state: WsState }

/// Log `msg` at error level.
fn log_error(sys: &SyscallTable, msg: &[u8]) {
    // SAFETY: `msg` is a readable slice.
    unsafe { dev_log(sys, 1, msg.as_ptr(), msg.len()) };
}

/// The socket refused a send: the connection is gone.
fn send_failed(sys: &SyscallTable, answer: i32) -> StepReturn {
    log_error(sys, b"[ws] send failed");
    StepReturn::error(answer)
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if state.is_null() || syscalls.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<WsState>() {
        return abi::answer::NO_MEMORY;
    }
    // SAFETY: the caller's contract: `state` is `state_size` writable bytes
    // and `params` is `params_len` readable bytes when it is not null.
    unsafe {
        core::ptr::write_bytes(state, 0, core::mem::size_of::<WsState>());
        let st = &mut *(state as *mut WsState);
        st.syscalls = syscalls as *const SyscallTable;
        st.in_chan = in_chan;
        st.out_chan = out_chan;
        st.handle = -1;
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(st, params, params_len);
        } else {
            params_def::set_defaults(st);
        }
    }
    0
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: the state `module_new` built, the step's alone for its
    // duration; the host imports read and write only the slices they are
    // handed.
    unsafe {
        let st = &mut *(state as *mut WsState);
        let sys = &*st.syscalls;

        // Lazy connect on first step.
        if !st.opened {
            let h = host_ws_open(st.url.as_ptr(), st.url_len as usize);
            if h < 0 {
                log_error(sys, b"[ws] open failed");
                return StepReturn::error(h);
            }
            st.handle = h;
            st.opened = true;
        }

        // ── TX: in_chan → host_ws_send ──
        if st.in_chan >= 0 {
            // Drain pending retry buffer first.
            if st.tx_pending_len > 0 {
                let sent = host_ws_send(st.handle, st.tx.as_ptr(), st.tx_pending_len);
                if sent < 0 {
                    return send_failed(sys, sent);
                }
                if sent > 0 {
                    let s = sent as usize;
                    let s = s.min(st.tx_pending_len);
                    st.tx_pending_len = shift_consume(st.tx.as_mut_ptr(), st.tx_pending_len, s);
                }
            }
            // Only pull new input if pending drained.
            while st.tx_pending_len == 0 {
                let n = (sys.channel_read)(st.in_chan, st.tx.as_mut_ptr(), st.tx.len());
                if n <= 0 {
                    break;
                }
                let n = n as usize;
                let sent = host_ws_send(st.handle, st.tx.as_ptr(), n);
                if sent < 0 {
                    return send_failed(sys, sent);
                }
                // A short send (0 before the socket opens) stashes the
                // tail: the bytes were already pulled from `in_chan`, so
                // dropping them on back-pressure would lose stream data.
                let s = (sent as usize).min(n);
                if s < n {
                    st.tx_pending_len = shift_consume(st.tx.as_mut_ptr(), n, s);
                    break;
                }
                // Fully sent — loop to read more.
            }
        }

        // ── RX: host_ws_recv → out_chan ──
        if st.out_chan >= 0 {
            // Drain pending retry buffer first.
            if st.rx_pending_len > 0 {
                let written = (sys.channel_write)(st.out_chan, st.rx.as_ptr(), st.rx_pending_len);
                if written > 0 {
                    let w = (written as usize).min(st.rx_pending_len);
                    st.rx_pending_len = shift_consume(st.rx.as_mut_ptr(), st.rx_pending_len, w);
                }
            }
            // Only pull new WS frames if pending drained.
            while st.rx_pending_len == 0 {
                let n = host_ws_recv(st.handle, st.rx.as_mut_ptr(), st.rx.len());
                if n < 0 {
                    // Ended, with every received message delivered.
                    log_error(sys, b"[ws] connection ended");
                    return StepReturn::error(n);
                }
                if n == 0 {
                    break;
                }
                let n = n as usize;
                let written = (sys.channel_write)(st.out_chan, st.rx.as_ptr(), n);
                // Treat any non-positive return (CHAN_EAGAIN, error)
                // as a 0-byte partial write and stash the tail. The
                // bytes were already pulled from the JS rxQueue, so
                // dropping on back-pressure would lose stream data.
                let w = if written > 0 {
                    (written as usize).min(n)
                } else {
                    0
                };
                if w < n {
                    // Stash unwritten tail.
                    st.rx_pending_len = shift_consume(st.rx.as_mut_ptr(), n, w);
                    break;
                }
            }
        }
    }
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
