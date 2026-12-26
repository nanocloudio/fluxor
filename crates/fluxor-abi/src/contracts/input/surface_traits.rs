// Contract: input::surface_traits — runtime environment-plane descriptor.
//
// Layer: contracts/input (public, stable).
//
// The host platform adapter (the "authority") publishes a snapshot of
// the *surface* the graph is presenting on: viewport geometry, derived
// orientation + size class, the input modalities currently present, and
// the audio output config. A module that wants to adapt to its
// environment wires an input port to this surface and reacts to each
// record; a module that ignores it keeps static-config behaviour, so the
// contract is purely additive.
//
// Producers: the browser authority (wasm_browser_surface_traits, driven by
// the page's viewport, media queries, gamepads and audio output), the
// host authority (a host provider: the display's geometry and the host's
// input devices), and bare-metal panels (static board manifest declaration).
// Consumers read the same wire shape regardless of which authority is on
// the other end — the capability-surface model.
//
// Two kinds of record share the channel, both 24 bytes, little-endian and
// 4-byte aligned, so a consumer strides the channel without parsing, and
// each a snapshot: the last of a kind is the state in force, whatever
// arrived of the other kind since. A consumer that wants one kind passes
// over the other.
//
// TRAITS, what the surface is:
//
//   [0]       msg_type        MSG_TRAITS
//   [1]       orientation     ORIENT_*
//   [2]       size_class_w    SIZE_*
//   [3]       size_class_h    SIZE_*
//   [4..6]    viewport_w_px   u16  usable content width, logical pixels
//   [6..8]    viewport_h_px   u16  usable content height
//   [8..10]   modalities      u16  MODALITY_* bitmask
//   [10]      gamepad_count   attached gamepads
//   [11]      audio_channels  0 none, 1 mono, 2 stereo, 6 = 5.1
//   [12..16]  audio_rate_hz   u32  output sample rate, 0 if no audio sink
//   [16..20]  epoch           u32  monotonic; bumps once per coalesced change
//   [20]      authority       AUTHORITY_*
//   [21]      display_count   attached displays; 0 = headless (audio-only).
//                             When 0, the geometry, orientation and
//                             size-class fields are meaningless and a
//                             consumer drives UI by audio and physical
//                             controls only.
//   [22]      dpr_eighths     surface pixels per logical pixel, in eighths:
//                             8 = 1x, 12 = 1.5x, 18 = 2.25x; 0 = unreported
//   [23]      visibility      VIS_*: focused, visible or hidden
//
// CONDITIONS, what the host has done to it and can do for it:
//
//   [0]       msg_type        MSG_CONDITIONS
//   [1]       audio_state     AUDIO_*
//   [2]       offered         u8  host actions the host can carry out here,
//                             a bit each (`accessibility::host_action_bit`)
//   [3]       held            u8  those in force now
//   [4..6]    inset_left_px   u16  logical pixels
//   [6..8]    inset_top_px    u16
//   [8..10]   inset_right_px  u16
//   [10..12]  inset_bottom_px u16
//   [12..16]  0
//   [16..20]  epoch           u32  the same count as TRAITS
//   [20..24]  0
//
// An authority with nothing to say in CONDITIONS never sends one, and a
// consumer that has had none takes every field as 0.
//
// INSETS. How far in from each edge of the viewport the screen's own shape
// or the system's bars may cover what is drawn: a camera cut-out, rounded
// corners, a home indicator. The surface still reaches the edges; a
// consumer keeps its controls and text inside.
//
// AUDIO. A host may hold a graph's sound back until the user presses
// something (`AUDIO_LOCKED`), and may take the output away and give it back
// (`AUDIO_INTERRUPTED`: a call, another application). Neither stops the
// graph; a consumer says so on screen while it lasts.
//
// HOST ACTIONS. What a node of the accessibility tree may ask of the host
// (`accessibility::HOST_ACTION_*`). A consumer offers the user no control
// for one that is not in `offered`, and draws a control for one in `held`
// as on.
//
// TWO PIXEL SPACES. Logical pixels are `viewport_w_px` / `viewport_h_px`
// (CSS pixels in a browser); size classes and layout key on these. Surface
// pixels are the pixels of the raster presented on the surface; pointer
// positions and accessibility bounds are in them. `dpr_eighths` tells a
// producer how many surface pixels to render per logical pixel for its
// raster to be presented 1:1: render at `viewport × dpr_eighths / 8`. A
// change of `dpr_eighths` bumps `epoch` under the same coalescing as a
// resize. A consumer reading 0 keeps its configured ratio.
//
// VISIBILITY. Whether the user can see the surface: `VIS_FOCUSED` (seen,
// and receiving input), `VIS_VISIBLE` (seen, input going elsewhere) or
// `VIS_HIDDEN` (not seen). An authority that cannot tell writes
// `VIS_FOCUSED`. A change bumps `epoch`. The node's operating state follows
// it on its own (`docs/architecture/power.md` §13); a consumer reads it to
// redraw once from its current state when the surface is seen again.

use crate::contracts::accessibility::HOST_ACTIONS_ALL;

/// Bytes a record of either kind takes. Fixed-width so consumers can stride
/// channel reads without parsing.
pub const EVENT_SIZE: usize = 24;

/// Byte offsets of the record's fields.
pub const OFF_MSG_TYPE: usize = 0;
pub const OFF_ORIENTATION: usize = 1;
pub const OFF_SIZE_CLASS_W: usize = 2;
pub const OFF_SIZE_CLASS_H: usize = 3;
pub const OFF_VIEWPORT_W_PX: usize = 4;
pub const OFF_VIEWPORT_H_PX: usize = 6;
pub const OFF_MODALITIES: usize = 8;
pub const OFF_GAMEPAD_COUNT: usize = 10;
pub const OFF_AUDIO_CHANNELS: usize = 11;
pub const OFF_AUDIO_RATE_HZ: usize = 12;
pub const OFF_EPOCH: usize = 16;
pub const OFF_AUTHORITY: usize = 20;
pub const OFF_DISPLAY_COUNT: usize = 21;
pub const OFF_DPR_EIGHTHS: usize = 22;
pub const OFF_VISIBILITY: usize = 23;

/// Byte offsets of a CONDITIONS record's own fields; `OFF_MSG_TYPE` and
/// `OFF_EPOCH` are the same in both kinds.
pub const OFF_AUDIO_STATE: usize = 1;
pub const OFF_OFFERED: usize = 2;
pub const OFF_HELD: usize = 3;
pub const OFF_INSET_LEFT_PX: usize = 4;
pub const OFF_INSET_TOP_PX: usize = 6;
pub const OFF_INSET_RIGHT_PX: usize = 8;
pub const OFF_INSET_BOTTOM_PX: usize = 10;

// ── Downstream: authority → consumer ─────────────────────────────────

/// Surface-state snapshot. The authority emits one record at startup
/// (so a freshly-wired consumer has a baseline) and one per coalesced
/// change thereafter, each with a fresh `epoch`.
pub const MSG_TRAITS: u8 = 0x01;
/// Snapshot of what the host has done to the surface and can do for it. The
/// authority emits one after the first TRAITS record, and one per change.
pub const MSG_CONDITIONS: u8 = 0x02;

// ── Orientation (record.orientation) ─────────────────────────────────

pub const ORIENT_PORTRAIT: u8 = 0;
pub const ORIENT_LANDSCAPE: u8 = 1;

// ── Size class (record.size_class_w / size_class_h) ──────────────────
// Coarse buckets — the "trait" an adaptive consumer keys on, so layout
// does not depend on exact pixels. Derived from viewport geometry with
// hysteresis (see `size_class_for`).

pub const SIZE_COMPACT: u8 = 0;
pub const SIZE_REGULAR: u8 = 1;
pub const SIZE_EXPANDED: u8 = 2;

// ── Modality bitfield (record.modalities) ────────────────────────────
// Which input modalities are currently present on the surface. The
// authority sets a bit when the modality is usable; it clears on
// detach (hot-plug). Bits 6 (ir_remote) and 7 (voice) are reserved.

pub const MODALITY_KEY: u16 = 0x0001;
pub const MODALITY_POINTER_FINE: u16 = 0x0002; // mouse / stylus
pub const MODALITY_POINTER_COARSE: u16 = 0x0004; // coarse pointer
pub const MODALITY_TOUCH: u16 = 0x0008;
pub const MODALITY_GAMEPAD: u16 = 0x0010;
pub const MODALITY_PHYSICAL_BUTTONS: u16 = 0x0020;

// ── Authority provenance (record.authority) ──────────────────────────

pub const AUTHORITY_BROWSER: u8 = 0;
/// A process host's own devices and window system.
pub const AUTHORITY_HOST: u8 = 1;
pub const AUTHORITY_PANEL: u8 = 2;

// ── Display presence (record.display_count) ──────────────────────────
// 0 = headless (no display at all — audio-only device like an rp2350 + I2S
// speaker; geometry/orientation/size-class are meaningless). 1 = single
// display. 2+ = multihead (per-head resolution not reported).
pub const DISPLAY_HEADLESS: u8 = 0;

// ── Device pixel ratio (record.dpr_eighths) ──────────────────────────

/// The authority reports no ratio.
pub const DPR_UNREPORTED: u8 = 0;
/// One surface pixel per logical pixel.
pub const DPR_1X: u8 = 8;

/// The `dpr_eighths` value for a ratio given in thousandths (1.5x is
/// 1500): the nearest eighth, halves up, clamped to `1..=255`. A reported
/// ratio is never 0, which means unreported.
pub const fn dpr_eighths_for(ratio_milli: u32) -> u8 {
    let eighths = (ratio_milli as u64 * 8 + 500) / 1000;
    if eighths < 1 {
        1
    } else if eighths > 255 {
        255
    } else {
        eighths as u8
    }
}

// ── Visibility (record.visibility) ───────────────────────────────────

/// Seen, and receiving input; what an authority that cannot tell reports.
pub const VIS_FOCUSED: u8 = 0;
/// Seen, with input going elsewhere: a window beside the focused one, a
/// page behind a dialog.
pub const VIS_VISIBLE: u8 = 1;
/// Not seen: a background tab, a minimised window, a locked screen, a
/// panel with its backlight off.
pub const VIS_HIDDEN: u8 = 2;

// ── Sound (conditions.audio_state) ───────────────────────────────────

/// The authority reports nothing about sound, or the graph plays none.
pub const AUDIO_UNREPORTED: u8 = 0;
/// The host holds the graph's sound back until the user presses something.
pub const AUDIO_LOCKED: u8 = 1;
/// Sound is heard.
pub const AUDIO_RUNNING: u8 = 2;
/// The host has taken the output away, for as long as something else has it.
pub const AUDIO_INTERRUPTED: u8 = 3;

// ── Size-class thresholds (px) with hysteresis ───────────────────────
// Single source of truth for every authority. The browser shim mirrors
// these constants in JS; the host / panel authorities call
// `size_class_for` directly. Hysteresis prevents a viewport hovering on
// a breakpoint from thrashing the class (and thus the epoch) every
// frame: a wider band must be crossed to *enter* the larger class than
// to *leave* it. The 900px expanded entry mirrors the existing
// `computeOrientation` desktop breakpoint in browser_overlay_runtime.js.

pub const COMPACT_ENTER_PX: u16 = 580; // shrink below this → compact
pub const REGULAR_ENTER_PX: u16 = 600; // grow to/above this → regular
pub const EXPANDED_LEAVE_PX: u16 = 880; // shrink below this → regular
pub const EXPANDED_ENTER_PX: u16 = 900; // grow to/above this → expanded

/// Resolve the size class for `px`, given the previously published
/// class `prev` (one of `SIZE_*`). Pure + deterministic, with the
/// hysteresis bands above. Pass `SIZE_REGULAR` as `prev` for a
/// cold start.
pub fn size_class_for(px: u16, prev: u8) -> u8 {
    match prev {
        SIZE_EXPANDED => {
            if px < EXPANDED_LEAVE_PX {
                if px < COMPACT_ENTER_PX {
                    SIZE_COMPACT
                } else {
                    SIZE_REGULAR
                }
            } else {
                SIZE_EXPANDED
            }
        }
        SIZE_COMPACT => {
            if px >= EXPANDED_ENTER_PX {
                SIZE_EXPANDED
            } else if px >= REGULAR_ENTER_PX {
                SIZE_REGULAR
            } else {
                SIZE_COMPACT
            }
        }
        // SIZE_REGULAR and any out-of-range prior value.
        _ => {
            if px >= EXPANDED_ENTER_PX {
                SIZE_EXPANDED
            } else if px < COMPACT_ENTER_PX {
                SIZE_COMPACT
            } else {
                SIZE_REGULAR
            }
        }
    }
}

/// Derive orientation from viewport geometry. Square counts as
/// landscape (matches the `w >= h` convention in the browser overlay).
pub fn orientation_for(w: u16, h: u16) -> u8 {
    if w >= h {
        ORIENT_LANDSCAPE
    } else {
        ORIENT_PORTRAIT
    }
}

/// One surface-traits record, by field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Traits {
    pub orientation: u8,
    pub size_class_w: u8,
    pub size_class_h: u8,
    pub viewport_w_px: u16,
    pub viewport_h_px: u16,
    pub modalities: u16,
    pub gamepad_count: u8,
    pub audio_channels: u8,
    pub audio_rate_hz: u32,
    pub epoch: u32,
    pub authority: u8,
    pub display_count: u8,
    /// Surface pixels per logical pixel in eighths; `DPR_UNREPORTED` when
    /// the authority reports none.
    pub dpr_eighths: u8,
    /// One of `VIS_*`.
    pub visibility: u8,
}

/// Read a record. `None` for a message type other than `MSG_TRAITS` or a
/// visibility no `VIS_*` names.
pub const fn decode(b: &[u8; EVENT_SIZE]) -> Option<Traits> {
    if b[OFF_MSG_TYPE] != MSG_TRAITS || b[OFF_VISIBILITY] > VIS_HIDDEN {
        return None;
    }
    Some(Traits {
        orientation: b[OFF_ORIENTATION],
        size_class_w: b[OFF_SIZE_CLASS_W],
        size_class_h: b[OFF_SIZE_CLASS_H],
        viewport_w_px: u16::from_le_bytes([b[OFF_VIEWPORT_W_PX], b[OFF_VIEWPORT_W_PX + 1]]),
        viewport_h_px: u16::from_le_bytes([b[OFF_VIEWPORT_H_PX], b[OFF_VIEWPORT_H_PX + 1]]),
        modalities: u16::from_le_bytes([b[OFF_MODALITIES], b[OFF_MODALITIES + 1]]),
        gamepad_count: b[OFF_GAMEPAD_COUNT],
        audio_channels: b[OFF_AUDIO_CHANNELS],
        audio_rate_hz: u32::from_le_bytes([
            b[OFF_AUDIO_RATE_HZ],
            b[OFF_AUDIO_RATE_HZ + 1],
            b[OFF_AUDIO_RATE_HZ + 2],
            b[OFF_AUDIO_RATE_HZ + 3],
        ]),
        epoch: u32::from_le_bytes([
            b[OFF_EPOCH],
            b[OFF_EPOCH + 1],
            b[OFF_EPOCH + 2],
            b[OFF_EPOCH + 3],
        ]),
        authority: b[OFF_AUTHORITY],
        display_count: b[OFF_DISPLAY_COUNT],
        dpr_eighths: b[OFF_DPR_EIGHTHS],
        visibility: b[OFF_VISIBILITY],
    })
}

/// The record for `traits`.
pub const fn encode(traits: &Traits) -> [u8; EVENT_SIZE] {
    let vw = traits.viewport_w_px.to_le_bytes();
    let vh = traits.viewport_h_px.to_le_bytes();
    let m = traits.modalities.to_le_bytes();
    let r = traits.audio_rate_hz.to_le_bytes();
    let e = traits.epoch.to_le_bytes();
    [
        MSG_TRAITS,
        traits.orientation,
        traits.size_class_w,
        traits.size_class_h,
        vw[0],
        vw[1],
        vh[0],
        vh[1],
        m[0],
        m[1],
        traits.gamepad_count,
        traits.audio_channels,
        r[0],
        r[1],
        r[2],
        r[3],
        e[0],
        e[1],
        e[2],
        e[3],
        traits.authority,
        traits.display_count,
        traits.dpr_eighths,
        traits.visibility,
    ]
}

/// One CONDITIONS record, by field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Conditions {
    /// One of `AUDIO_*`.
    pub audio_state: u8,
    /// Host actions the host can carry out here, a bit each.
    pub offered: u8,
    /// Host actions in force, a bit each; within `offered`.
    pub held: u8,
    pub inset_left_px: u16,
    pub inset_top_px: u16,
    pub inset_right_px: u16,
    pub inset_bottom_px: u16,
    pub epoch: u32,
}

/// Read a CONDITIONS record. `None` for another message type, an audio state
/// no `AUDIO_*` names, a bit no host action has, or a reserved byte that is
/// not 0.
pub const fn decode_conditions(b: &[u8; EVENT_SIZE]) -> Option<Conditions> {
    if b[OFF_MSG_TYPE] != MSG_CONDITIONS
        || b[OFF_AUDIO_STATE] > AUDIO_INTERRUPTED
        || b[OFF_OFFERED] & !HOST_ACTIONS_ALL != 0
        || b[OFF_HELD] & !b[OFF_OFFERED] != 0
        || b[12] | b[13] | b[14] | b[15] != 0
        || b[20] | b[21] | b[22] | b[23] != 0
    {
        return None;
    }
    Some(Conditions {
        audio_state: b[OFF_AUDIO_STATE],
        offered: b[OFF_OFFERED],
        held: b[OFF_HELD],
        inset_left_px: u16::from_le_bytes([b[OFF_INSET_LEFT_PX], b[OFF_INSET_LEFT_PX + 1]]),
        inset_top_px: u16::from_le_bytes([b[OFF_INSET_TOP_PX], b[OFF_INSET_TOP_PX + 1]]),
        inset_right_px: u16::from_le_bytes([b[OFF_INSET_RIGHT_PX], b[OFF_INSET_RIGHT_PX + 1]]),
        inset_bottom_px: u16::from_le_bytes([b[OFF_INSET_BOTTOM_PX], b[OFF_INSET_BOTTOM_PX + 1]]),
        epoch: u32::from_le_bytes([
            b[OFF_EPOCH],
            b[OFF_EPOCH + 1],
            b[OFF_EPOCH + 2],
            b[OFF_EPOCH + 3],
        ]),
    })
}

/// The record for `conditions`.
pub const fn encode_conditions(conditions: &Conditions) -> [u8; EVENT_SIZE] {
    let l = conditions.inset_left_px.to_le_bytes();
    let t = conditions.inset_top_px.to_le_bytes();
    let r = conditions.inset_right_px.to_le_bytes();
    let b = conditions.inset_bottom_px.to_le_bytes();
    let e = conditions.epoch.to_le_bytes();
    [
        MSG_CONDITIONS,
        conditions.audio_state,
        conditions.offered,
        conditions.held,
        l[0],
        l[1],
        t[0],
        t[1],
        r[0],
        r[1],
        b[0],
        b[1],
        0,
        0,
        0,
        0,
        e[0],
        e[1],
        e[2],
        e[3],
        0,
        0,
        0,
        0,
    ]
}

/// Whether `b` is a record an authority may send: either kind, whole and
/// valid.
pub const fn is_record(b: &[u8; EVENT_SIZE]) -> bool {
    decode(b).is_some() || decode_conditions(b).is_some()
}

const _: () = assert!(OFF_HELD + 1 == OFF_INSET_LEFT_PX);
const _: () = assert!(OFF_INSET_LEFT_PX + 2 == OFF_INSET_TOP_PX);
const _: () = assert!(OFF_INSET_TOP_PX + 2 == OFF_INSET_RIGHT_PX);
const _: () = assert!(OFF_INSET_RIGHT_PX + 2 == OFF_INSET_BOTTOM_PX);
const _: () = assert!(OFF_INSET_BOTTOM_PX + 2 == 12);

const _: () = assert!(OFF_MSG_TYPE == 0);
const _: () = assert!(OFF_MSG_TYPE + 1 == OFF_ORIENTATION);
const _: () = assert!(OFF_ORIENTATION + 1 == OFF_SIZE_CLASS_W);
const _: () = assert!(OFF_SIZE_CLASS_W + 1 == OFF_SIZE_CLASS_H);
const _: () = assert!(OFF_SIZE_CLASS_H + 1 == OFF_VIEWPORT_W_PX);
const _: () = assert!(OFF_VIEWPORT_W_PX + 2 == OFF_VIEWPORT_H_PX);
const _: () = assert!(OFF_VIEWPORT_H_PX + 2 == OFF_MODALITIES);
const _: () = assert!(OFF_MODALITIES + 2 == OFF_GAMEPAD_COUNT);
const _: () = assert!(OFF_GAMEPAD_COUNT + 1 == OFF_AUDIO_CHANNELS);
const _: () = assert!(OFF_AUDIO_CHANNELS + 1 == OFF_AUDIO_RATE_HZ);
const _: () = assert!(OFF_AUDIO_RATE_HZ + 4 == OFF_EPOCH);
const _: () = assert!(OFF_EPOCH + 4 == OFF_AUTHORITY);
const _: () = assert!(OFF_AUTHORITY + 1 == OFF_DISPLAY_COUNT);
const _: () = assert!(OFF_DISPLAY_COUNT + 1 == OFF_DPR_EIGHTHS);
const _: () = assert!(OFF_DPR_EIGHTHS + 1 == OFF_VISIBILITY);
const _: () = assert!(OFF_VISIBILITY + 1 == EVENT_SIZE);
