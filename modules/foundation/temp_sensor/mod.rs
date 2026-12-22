//! Temperature Sensor PIC Module
//!
//! Periodically reads the RP2350 onboard temperature sensor (ADC channel 4),
//! converts the raw 12-bit value to millidegrees Celsius, and writes 4 bytes
//! (i32 LE) to the output channel.
//!
//! **Params:**
//! - `interval_ms`: Read interval in milliseconds (default 5000): the
//!   module's cadence (`cadence_param`), on which the kernel steps it
//!
//! **Output:** 4 bytes i32 LE — temperature in millidegrees Celsius
//!   e.g., 27000 = 27.000 C

#![no_std]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

// ============================================================================
// Constants
// ============================================================================

/// ADC channel for RP2350 onboard temperature sensor
const TEMP_CHANNEL: u8 = 4;

// ============================================================================
// State
// ============================================================================

#[repr(C)]
struct TempState {
    syscalls: *const SyscallTable,
    out_chan: i32,
    adc_handle: i32,
    /// The time before which a step starts no reading: a step its cadence
    /// did not bring (an output drained) waits for the next.
    due_us: u64,
    interval_ms: u32,
    /// Which sensor this is, stamped on every reading. A graph may place several
    /// of these against different ADC channels, and a consumer folding them into
    /// keyed lanes needs to tell them apart without inferring it from the edge.
    sensor_id: u16,
    /// Monotonic per-sensor sequence. A consumer detects a gap — a reading the
    /// ring dropped — by the step, which a timestamp cannot distinguish from a
    /// sensor that simply read late.
    seq: u32,
    reading: bool,
    initialized: bool,
}

// ============================================================================
// Parameters
// ============================================================================

mod params_def {
    use super::p_u32;
    use super::TempState;

    fluxor_rt::define_params! {
        TempState;

        1, interval_ms, u32, 5000
            => |s, d, len| { s.interval_ms = p_u32(d, len, 0, 5000); };
        2, sensor_id, u32, 0
            => |s, d, len| { s.sensor_id = p_u32(d, len, 0, 0) as u16; };
    }
}

// ============================================================================
// Temperature conversion (integer-only, no floats)
// ============================================================================

/// Convert 12-bit ADC raw value to millidegrees Celsius.
///
/// RP2350 temp sensor: T = 27 - (V - 0.706) / 0.001721
/// V = raw * 3300 / 4096 (millivolts)
/// T_milli = 27000 - (V_mV - 706) * 1000 / 1721
fn raw_to_milli_celsius(raw: u16) -> i32 {
    let v_mv = (raw as i32 * 3300) / 4096;
    27000 - ((v_mv - 706) * 1000) / 1721
}

// ============================================================================
// Module API
// ============================================================================

fluxor_rt::module_facts! { state: TempState }

// Same figure as data, so `pack` records it and a sensor graph's arena demand is
// summable at compose time.

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[no_mangle]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    _in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return abi::answer::INVALID;
        }
        if state_size < core::mem::size_of::<TempState>() {
            return abi::answer::NO_MEMORY;
        }

        let s = &mut *(state as *mut TempState);
        s.syscalls = syscalls as *const SyscallTable;
        s.out_chan = out_chan;
        s.adc_handle = -1;
        s.due_us = 0;
        s.reading = false;
        s.initialized = false;
        s.sensor_id = 0;
        s.seq = 0;

        // Parse params
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;

        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }

        0
    }
}

#[no_mangle]
#[link_section = ".text.module_step"]
pub extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        if state.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }
        let s = &mut *(state as *mut TempState);
        if s.syscalls.is_null() {
            return StepReturn::error(abi::answer::FAILED);
        }

        let sys = &*s.syscalls;

        // Lazy init: open the ADC handle on the first step, through the
        // handle-scoped provider API so the kernel tracks it against its
        // contract.
        if !s.initialized {
            // Open ADC channel 4 (temp sensor)
            let mut ch = [TEMP_CHANNEL];
            let handle = (sys.provider_open)(HAL_ADC_CONTRACT, ADC_OPEN, ch.as_mut_ptr(), 1);
            if handle < 0 {
                return StepReturn::error(handle);
            }
            s.adc_handle = handle;
            s.initialized = true;
        }

        // Not currently reading: a step of its cadence starts one.
        if !s.reading {
            let now = dev_micros(sys);
            if now < s.due_us {
                return StepReturn::Continue;
            }
            let rc = (sys.provider_call)(
                s.adc_handle,
                ADC_READ,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
            );
            if rc < 0 {
                return StepReturn::error(rc);
            }
            // The next reading is its cadence's, an eighth of the period
            // early at most.
            let period_us = u64::from(s.interval_ms) * 1000;
            s.due_us = now.saturating_add(period_us - (period_us >> 3));
            s.reading = true;
            // The conversion takes microseconds and raises no event.
            dev_wake_in(sys, CONVERSION_US);
            return StepReturn::Continue;
        }

        // ADC read in progress — poll for result
        let result = (sys.provider_call)(
            s.adc_handle,
            ADC_POLL,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
        if result <= 0 {
            dev_wake_in(sys, CONVERSION_US);
            return StepReturn::Continue; // still pending
        }

        // Got raw ADC value — convert to millidegrees Celsius
        let temp_mc = raw_to_milli_celsius(result as u16);

        // Emit one `SensorSample`: a TYPED measurement rather than anonymous
        // bytes a consumer has to be told the meaning of.
        //
        // What the quantity IS travels as the `quantity = temperature`
        // capability fact, which the composer checks when it binds this port;
        // what the reading is scaled BY travels in the record, so millidegrees
        // is `value` in units of `10^-3`. Between them a consumer needs no
        // out-of-band knowledge of this driver, which is the coupling the graph
        // model exists to remove.
        let poll = (sys.channel_poll)(s.out_chan, POLL_OUT);
        if poll > 0 && ((poll as u32) & POLL_OUT) != 0 {
            let mut rec = [0u8; abi::contracts::sensor::SAMPLE_SIZE];
            // Monotonic device time: the reading's own time, which is what an
            // event-time window folds on. Not the delivery time.
            let t_micros = dev_micros(sys);
            if abi::contracts::sensor::encode(
                &mut rec,
                s.sensor_id,
                0,
                -3,
                s.seq,
                t_micros,
                temp_mc as i64,
            )
            .is_some()
            {
                (sys.channel_write)(s.out_chan, rec.as_ptr(), rec.len());
                s.seq = s.seq.wrapping_add(1);
            }
        }

        s.reading = false;

        StepReturn::Continue
    }
}

/// When a started conversion is looked at again, in microseconds.
const CONVERSION_US: u32 = 100;

// Contract ids + opcodes (mirror kernel::module::provider::contract + abi paths).
const HAL_ADC_CONTRACT: u32 = abi::registry::adc::ID as u32;
const ADC_OPEN: u32 = abi::registry::adc::OPEN;
const ADC_READ: u32 = abi::registry::adc::READ;
const ADC_POLL: u32 = abi::registry::adc::POLL;

// ============================================================================
// Panic Handler
// ============================================================================

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
