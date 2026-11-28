//! The std-only half of the `linux_surface_traits` authority: the
//! `/proc/bus/input/devices` modality scan and the audio-config readback.
//! The size-class hysteresis is the contract's own
//! (`abi::contracts::input::surface_traits::size_class_for`).

use crate::abi::contracts::input::surface_traits::{
    MODALITY_GAMEPAD, MODALITY_KEY, MODALITY_POINTER_FINE, MODALITY_TOUCH,
};
use crate::arch::atomic::{AtomicU32, Ordering};

/// Audio output config, published by `linux_audio` on construction. Packed
/// `(channels << 24) | (rate_hz & 0x00FF_FFFF)`; `0` = no audio sink.
pub static SURFACE_AUDIO: AtomicU32 = AtomicU32::new(0);

/// Scan the body of `/proc/bus/input/devices` for present input modalities and
/// the attached gamepad count. Pure + unit-tested. Keys off the `H: Handlers=`
/// line (kbd / mouse / event / jsN) and the `B: ABS=` capability mask. KEY is
/// always reported — a Linux surface always has a key path.
pub fn scan_devices(devices: &str) -> (u16, u8) {
    let mut m = MODALITY_KEY;
    let mut pads: u8 = 0;
    for line in devices.lines() {
        let l = line.trim_start();
        if let Some(rest) = l.strip_prefix("H: Handlers=") {
            if rest.contains("mouse") {
                m |= MODALITY_POINTER_FINE;
            }
            // Each `jsN` token is one game controller.
            for tok in rest.split_whitespace() {
                if tok.starts_with("js") && tok[2..].bytes().all(|b| b.is_ascii_digit()) {
                    m |= MODALITY_GAMEPAD;
                    pads = pads.saturating_add(1);
                }
            }
        } else if let Some(rest) = l.strip_prefix("B: ABS=") {
            let mask = rest.trim();
            // A long / multi-word ABS mask indicates multitouch ABS axes.
            if mask.len() > 8 || mask.split_whitespace().count() > 1 {
                m |= MODALITY_TOUCH;
            }
        }
    }
    (m, pads)
}

pub fn read_audio() -> (u8, u32) {
    let a = SURFACE_AUDIO.load(Ordering::Relaxed);
    if a == 0 {
        (0, 0)
    } else {
        ((a >> 24) as u8, a & 0x00FF_FFFF)
    }
}
