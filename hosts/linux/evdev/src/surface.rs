//! The surface's traits authority on a Linux host: the `linux_surface_traits`
//! module this provider serves beside the pointer.
//!
//! It states one `SurfaceTraits` record (`abi::contracts::input::surface_traits`)
//! at the start and one whenever a field changes:
//!
//! - geometry, orientation and size class: the viewport of the last record
//!   on `display` (the display's `traits`), else the configured extent;
//! - input modalities and the gamepad count: [`scan_devices`] over
//!   `/proc/bus/input/devices`, read again every [`RESCAN`], so a device
//!   plugged in or out moves the epoch;
//! - audio channels and rate: the last record on `audio` (the audio sink's
//!   `traits`); none until one arrives.
//!
//! And one CONDITIONS record, after the first of those and whenever a field
//! of its own changes, of what its inputs say in theirs: the host actions
//! and insets from the display, the state of the sound from the audio sink.
//! None goes out while neither has said anything.
//!
//! The first record waits for the first record of each wired input, at
//! most [`FIRST_WAIT`], so a consumer's first view of the surface carries
//! the display's extent and the audio format when they are wired. A record
//! is committed (its fields the new baseline, the epoch moved, the
//! size-class hysteresis advanced) only once the lane has taken it, so a
//! record a full ring refuses is offered again rather than lost.

use std::time::Duration;

use fluxor_abi::contracts::input::surface_traits::{
    self as st, size_class_for, MODALITY_GAMEPAD, MODALITY_KEY, MODALITY_POINTER_FINE,
    MODALITY_TOUCH, SIZE_REGULAR,
};

/// How often the input devices are enumerated again.
pub const RESCAN: Duration = Duration::from_secs(2);

/// The longest the first record waits for the wired inputs' first records.
pub const FIRST_WAIT: Duration = Duration::from_millis(500);

/// Where the host lists its input devices.
pub const DEVICES: &str = "/proc/bus/input/devices";

/// The channel table this module's provider states: `events` out, then the
/// `display` and `audio` inputs, one record shape each.
pub fn ports() -> String {
    let e = format!("SurfaceTraits:bytes:{}", st::EVENT_SIZE);
    format!("{e};{e};{e}")
}

/// Channel indices, in [`ports`] order.
pub mod ch {
    pub const EVENTS: usize = 0;
    pub const DISPLAY: usize = 1;
    pub const AUDIO: usize = 2;
}

/// Present input modalities and the attached gamepad count in the body of
/// `/proc/bus/input/devices`. Keys off the `H: Handlers=` line (`mouse`,
/// `jsN`) and the `B: ABS=` capability mask. A key path is always reported.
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
            // A long or multi-word ABS mask names multitouch axes.
            if mask.len() > 8 || mask.split_whitespace().count() > 1 {
                m |= MODALITY_TOUCH;
            }
        }
    }
    (m, pads)
}

/// The modalities now: the device list scanned, or a key path alone when
/// it cannot be read (a container, a restricted mount) — never "no input
/// at all".
pub fn read_devices() -> (u16, u8) {
    std::fs::read_to_string(DEVICES)
        .map(|t| scan_devices(&t))
        .unwrap_or((MODALITY_KEY, 0))
}

/// Whole records out of the pieces one input channel delivers.
#[derive(Default)]
struct Records {
    buf: Vec<u8>,
}

impl Records {
    /// Take `piece`; the last whole record of each kind it completes that the
    /// contract reads, if any.
    fn feed(&mut self, piece: &[u8]) -> (Option<st::Traits>, Option<st::Conditions>) {
        self.buf.extend_from_slice(piece);
        let mut last = (None, None);
        let whole = self.buf.len() / st::EVENT_SIZE * st::EVENT_SIZE;
        for rec in self.buf[..whole].chunks_exact(st::EVENT_SIZE) {
            let rec: &[u8; st::EVENT_SIZE] = rec.try_into().unwrap_or(&[0; st::EVENT_SIZE]);
            if let Some(t) = st::decode(rec) {
                last.0 = Some(t);
            } else if let Some(c) = st::decode_conditions(rec) {
                last.1 = Some(c);
            }
        }
        self.buf.drain(..whole);
        last
    }
}

/// The authority's state.
pub struct Authority {
    width: u16,
    height: u16,
    /// The audio sink's format, packed `(channels << 24) | rate`.
    audio: u32,
    modalities: u16,
    pads: u8,
    prev_w_class: u8,
    prev_h_class: u8,
    last: Option<(u16, u16, u16, u8, u32)>,
    /// What the inputs say in their CONDITIONS, put together, and as last
    /// taken; the epoch in either is 0.
    conditions: st::Conditions,
    last_conditions: st::Conditions,
    epoch: u32,
    display_in: Records,
    audio_in: Records,
    /// Wired inputs that have stated no record yet.
    awaiting_display: bool,
    awaiting_audio: bool,
}

impl Authority {
    /// An authority whose extent is `width` x `height` until the display
    /// states its own.
    pub fn new(width: u16, height: u16) -> Authority {
        Authority::awaiting(width, height, false, false)
    }

    /// As [`Authority::new`], its first record waiting for the first record
    /// of the display's and the audio sink's input where wired
    /// ([`Authority::waiting`]).
    pub fn awaiting(width: u16, height: u16, display: bool, audio: bool) -> Authority {
        Authority {
            width,
            height,
            audio: 0,
            modalities: 0,
            pads: 0,
            prev_w_class: SIZE_REGULAR,
            prev_h_class: SIZE_REGULAR,
            last: None,
            conditions: st::Conditions::default(),
            last_conditions: st::Conditions::default(),
            epoch: 0,
            display_in: Records::default(),
            audio_in: Records::default(),
            awaiting_display: display,
            awaiting_audio: audio,
        }
    }

    /// Whether the first record still waits for a wired input's first
    /// record. The caller states it anyway once [`FIRST_WAIT`] has passed
    /// ([`Authority::stop_waiting`]).
    pub fn waiting(&self) -> bool {
        self.last.is_none() && (self.awaiting_display || self.awaiting_audio)
    }

    /// The first record waits no longer.
    pub fn stop_waiting(&mut self) {
        self.awaiting_display = false;
        self.awaiting_audio = false;
    }

    /// The input devices present now.
    pub fn set_devices(&mut self, modalities: u16, pads: u8) {
        self.modalities = modalities;
        self.pads = pads;
    }

    /// Bytes from the display's `traits`: its last viewport is the extent,
    /// and its last host actions and insets are the surface's.
    pub fn display(&mut self, piece: &[u8]) {
        let (traits, conditions) = self.display_in.feed(piece);
        if let Some(c) = conditions {
            self.conditions = st::Conditions {
                audio_state: self.conditions.audio_state,
                epoch: 0,
                ..c
            };
        }
        if let Some(t) = traits {
            self.awaiting_display = false;
            if t.viewport_w_px > 0 && t.viewport_h_px > 0 {
                self.width = t.viewport_w_px;
                self.height = t.viewport_h_px;
            }
        }
    }

    /// Bytes from the audio sink's `traits`: its last format is reported,
    /// and the state of its sound.
    pub fn audio(&mut self, piece: &[u8]) {
        let (traits, conditions) = self.audio_in.feed(piece);
        if let Some(c) = conditions {
            self.conditions.audio_state = c.audio_state;
        }
        if let Some(t) = traits {
            self.awaiting_audio = false;
            self.audio = (u32::from(t.audio_channels) << 24) | (t.audio_rate_hz & 0x00FF_FFFF);
        }
    }

    fn key(&self) -> (u16, u16, u16, u8, u32) {
        (
            self.width,
            self.height,
            self.modalities,
            self.pads,
            self.audio,
        )
    }

    /// The record owed, if a field changed since the last one of its kind
    /// taken (or no TRAITS record has been): computed without committing
    /// anything. TRAITS goes first.
    pub fn owed(&self) -> Option<[u8; st::EVENT_SIZE]> {
        if self.waiting() {
            return None;
        }
        if self.last == Some(self.key()) {
            return (self.conditions != self.last_conditions).then(|| {
                st::encode_conditions(&st::Conditions {
                    epoch: self.epoch.wrapping_add(1),
                    ..self.conditions
                })
            });
        }
        let (w, h) = (self.width, self.height);
        Some(st::encode(&st::Traits {
            orientation: st::orientation_for(w, h),
            size_class_w: size_class_for(w, self.prev_w_class),
            size_class_h: size_class_for(h, self.prev_h_class),
            viewport_w_px: w,
            viewport_h_px: h,
            modalities: self.modalities,
            gamepad_count: self.pads,
            audio_channels: (self.audio >> 24) as u8,
            audio_rate_hz: self.audio & 0x00FF_FFFF,
            epoch: self.epoch.wrapping_add(1),
            authority: st::AUTHORITY_HOST,
            // A Linux host presents on one display: a window or a framebuffer.
            display_count: 1,
            // The display takes a raster of the viewport's own extent and
            // magnifies it itself, so a surface pixel is a logical pixel.
            dpr_eighths: st::DPR_1X,
            // A panel cannot tell whether it is seen.
            visibility: st::VIS_FOCUSED,
        }))
    }

    /// The record [`Authority::owed`] gave was taken: it is the baseline.
    pub fn taken(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        if self.last == Some(self.key()) {
            self.last_conditions = self.conditions;
            return;
        }
        self.prev_w_class = size_class_for(self.width, self.prev_w_class);
        self.prev_h_class = size_class_for(self.height, self.prev_h_class);
        self.last = Some(self.key());
    }
}
