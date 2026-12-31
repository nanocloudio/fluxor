//! What the display is asked to be: its argument, its channels, and the
//! records it states of itself.

use std::collections::VecDeque;

use fluxor_abi::contracts::input::{key, pointer, surface_traits, text};
use fluxor_abi::contracts::{video_placement, video_scanout};
use fluxor_contracts::provider_args;

/// The lane channels, in table order: each carries one port of the
/// display's (`modules/platform/linux/linux_display/manifest.toml`'s
/// `[host_provider]`, which states the same table). Both sides go through
/// them in this order.
pub mod ch {
    /// `placement` in: where the layers lie under `pixels`. A set is written
    /// ahead of its picture, and so it is read ahead of it.
    pub const PLACEMENT: usize = 0;
    /// `pixels` in.
    pub const PIXELS: usize = 1;
    /// `tree` in.
    pub const TREE: usize = 2;
    /// `pointer` out.
    pub const POINTER: usize = 3;
    /// `keys` out.
    pub const KEYS: usize = 4;
    /// `text` out.
    pub const TEXT: usize = 5;
    /// `traits` out: the extent presented, and whether it is seen.
    pub const TRAITS: usize = 6;
    /// `layer0` in, and the layers after it.
    pub const LAYER0: usize = 7;
    /// `frames` in, and `frames0` and the ones after it: the GPU inputs.
    pub const FRAMES: usize = LAYER0 + super::LAYERS;
    /// `outcomes` out, and `outcomes0` and the ones after it: what became of
    /// each GPU input's frames.
    pub const OUTCOMES: usize = FRAMES + super::GPU_INPUTS;
    /// `closed` out: the user has closed the window.
    pub const CLOSED: usize = OUTCOMES + super::GPU_INPUTS;
}

/// The `layer<N>` ports: the raster inputs of a picture the display can show
/// under it.
pub const LAYERS: usize = 4;

/// The ports that take frames a GPU provider draws: `frames`, the picture on
/// top, and after it `frames<N>`, the GPU form of `layer<N>`.
pub const GPU_INPUTS: usize = 1 + LAYERS;

/// The name of GPU input `k`'s port, `stem` being `frames` or `outcomes`.
pub fn gpu_port(stem: &str, k: usize) -> String {
    match k.checked_sub(1) {
        None => stem.to_string(),
        Some(layer) => format!("{stem}{layer}"),
    }
}

/// The GPU input whose port of `stem` is named `port`.
fn gpu_input(stem: &str, port: &str) -> Option<usize> {
    (0..GPU_INPUTS).find(|&k| gpu_port(stem, k) == port)
}

/// The most of the `pixels` stream one lane record carries.
pub const PIXELS_PIECE: usize = 256 * 1024;

/// The most of the `tree` stream one lane record carries.
pub const TREE_PIECE: usize = 64 * 1024;

/// The longest record of a `VideoScanout` port: a frame and the set of
/// layers that belongs to it.
pub const FRAME_MOST: usize =
    video_scanout::FRAME_LEN + video_placement::LAYERS_MAX * video_placement::RECORD_SIZE;

/// The channel table this provider states in its `HELLO`.
pub fn ports() -> String {
    let raster = format!("VideoRaster:bytes:{PIXELS_PIECE}");
    let fixed = format!(
        "VideoPlacement:bytes:{};{raster};AccessibilityTree:bytes:{TREE_PIECE};\
         PointerEvents:bytes:{};KeyEvents:bytes:{};TextEvents:bytes:{};SurfaceTraits:bytes:{}",
        video_placement::RECORD_SIZE,
        pointer::EVENT_SIZE,
        key::EVENT_SIZE,
        text::MAX_RECORD,
        surface_traits::EVENT_SIZE,
    );
    let layers = vec![raster; LAYERS].join(";");
    // A frame's record says at byte 4 how much follows its fixed part.
    let frame = format!(
        "VideoScanout:len32@4+{}:{FRAME_MOST}",
        video_scanout::FRAME_LEN
    );
    let outcome = format!("VideoScanoutOutcome:bytes:{}", video_scanout::OUTCOME_LEN);
    let frames = vec![frame; GPU_INPUTS].join(";");
    let outcomes = vec![outcome; GPU_INPUTS].join(";");
    let closed = format!("OctetStream:bytes:{}", CLOSED.len());
    format!("{fixed};{layers};{frames};{outcomes};{closed}")
}

/// The record on `closed`: 0, a 32-bit number, lowest byte first. A program
/// that ends when its window is closed ends with it as its status.
pub const CLOSED: [u8; 4] = [0; 4];

/// The largest surface the display takes on either axis: the `width` and
/// `height` facts of its `pixels` port.
pub const MAX_EXTENT: u16 = 4096;

/// How a presented frame is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Each presented frame written as a PPM file.
    File,
    /// Nothing.
    Null,
    /// A host window, each surface pixel `scale` x `scale` window pixels.
    Window,
    /// No window: each presented frame written as a PPM file when `path`
    /// names one, and the input a window would report played from the
    /// `events` script ([`crate::events`]).
    Headless,
}

/// Why the frames of the GPU inputs are not shown in `mode`; `None` when they
/// are.
pub fn unshown(mode: Mode) -> Option<&'static str> {
    match mode {
        Mode::Null => Some("null mode shows nothing"),
        Mode::File | Mode::Window | Mode::Headless => None,
    }
}

/// Which of the display's ports the graph wired.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wired {
    pub pixels: bool,
    pub tree: bool,
    pub pointer: bool,
    pub keys: bool,
    pub text: bool,
    pub traits: bool,
    pub placement: bool,
    /// Which `layer<N>` ports.
    pub layers: [bool; LAYERS],
    /// Which GPU inputs, and which of their `outcomes`.
    pub frames: [bool; GPU_INPUTS],
    pub outcomes: [bool; GPU_INPUTS],
    pub closed: bool,
}

/// The provider's argument, as the composer writes it from the instance's
/// params (`mode`, `path`, `width`, `height`, `scale`, `resizable`), the ports
/// the graph
/// wired (`wired`) and, for a display linked to GPU providers, its own name
/// and theirs (`instance`, `peers`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Args {
    pub mode: Mode,
    /// The file mode's path; `%04d` in it is the frame's number.
    pub path: String,
    pub width: u32,
    pub height: u32,
    pub scale: u32,
    /// The window is as large as its user makes it, not as the picture.
    pub resizable: bool,
    pub wired: Wired,
    /// The GPU input each linked GPU provider draws for, in the order of the
    /// links.
    pub peers: Vec<usize>,
    /// Headless mode's input script, a file; empty for none.
    pub events: String,
}

/// The mark in `wired` of the layer's or GPU input's port named `port`.
fn numbered<'a>(wired: &'a mut Wired, port: &str) -> Option<&'a mut bool> {
    if let Some(n) = (0..LAYERS).find(|n| port == format!("layer{n}")) {
        return wired.layers.get_mut(n);
    }
    if let Some(k) = gpu_input("frames", port) {
        return wired.frames.get_mut(k);
    }
    wired.outcomes.get_mut(gpu_input("outcomes", port)?)
}

impl Args {
    pub fn parse(text: &str) -> Result<Args, String> {
        let mut a = Args {
            mode: Mode::File,
            path: String::new(),
            width: 480,
            height: 480,
            scale: 1,
            resizable: false,
            wired: Wired::default(),
            peers: Vec::new(),
            events: String::new(),
        };
        for (k, v) in provider_args::parse(text)? {
            let num = |v: &str| {
                v.parse::<u32>()
                    .map_err(|_| format!("`{k}` is not a number: {v:?}"))
            };
            match k.as_str() {
                "mode" => {
                    a.mode = match v.as_str() {
                        "file" => Mode::File,
                        "null" => Mode::Null,
                        "window" => Mode::Window,
                        "headless" => Mode::Headless,
                        other => {
                            return Err(format!(
                                "`mode` is {other:?}: file, null, window or headless"
                            ))
                        }
                    }
                }
                "path" => a.path = v,
                "events" => a.events = v,
                "width" => a.width = num(&v)?,
                "height" => a.height = num(&v)?,
                "scale" => a.scale = num(&v)?,
                "resizable" => {
                    a.resizable = match v.as_str() {
                        "0" => false,
                        "1" => true,
                        other => return Err(format!("`resizable` is {other:?}: 0 or 1")),
                    }
                }
                "wired" => {
                    for port in v.split(',').filter(|p| !p.is_empty()) {
                        match port {
                            "pixels" => a.wired.pixels = true,
                            "tree" => a.wired.tree = true,
                            "pointer" => a.wired.pointer = true,
                            "keys" => a.wired.keys = true,
                            "text" => a.wired.text = true,
                            "traits" => a.wired.traits = true,
                            "placement" => a.wired.placement = true,
                            "closed" => a.wired.closed = true,
                            other => match numbered(&mut a.wired, other) {
                                Some(wired) => *wired = true,
                                None => return Err(format!("`wired` names {other:?}, no port")),
                            },
                        }
                    }
                }
                // What its peers know it by. The spawner, which reads the
                // same words, links them.
                provider_args::INSTANCE => {}
                provider_args::PEERS => {
                    for (port, peer) in provider_args::peers(&v)? {
                        let input = gpu_input("frames", &port).ok_or_else(|| {
                            format!("`{k}` links `{peer}` to {port:?}, no GPU input")
                        })?;
                        a.peers.push(input);
                    }
                }
                _ => return Err(format!("unknown argument `{k}`")),
            }
        }
        let extent = 1..=u32::from(MAX_EXTENT);
        if !extent.contains(&a.width) || !extent.contains(&a.height) {
            return Err(format!(
                "the surface is {}x{}: each side 1..={MAX_EXTENT}",
                a.width, a.height
            ));
        }
        if !(1..=16).contains(&a.scale) {
            return Err(format!("`scale` is {}: 1..=16", a.scale));
        }
        if a.mode == Mode::File && a.path.is_empty() {
            return Err("file mode names no `path`".into());
        }
        if !a.wired.pixels && !a.wired.frames[0] {
            return Err("neither `pixels` nor `frames` is wired: no picture reaches it".into());
        }
        if let Some(n) = (0..LAYERS).find(|&n| a.wired.layers[n] && a.wired.frames[n + 1]) {
            return Err(format!(
                "`layer{n}` and `frames{n}` are both wired: they are two forms of one layer"
            ));
        }
        if let Some(&k) = a.peers.iter().find(|&&k| !a.wired.frames[k]) {
            return Err(format!(
                "`peers` links a GPU provider to `{}`, which is not wired",
                gpu_port("frames", k)
            ));
        }
        let layered = a.wired.layers.contains(&true) || a.wired.frames[1..].contains(&true);
        if layered && !a.wired.placement && !a.wired.frames[0] {
            return Err(
                "a layer is wired and neither `placement` nor `frames`, which say where it lies, \
                 is"
                .into(),
            );
        }
        if a.mode != Mode::Headless && !a.events.is_empty() {
            return Err("`events` is headless mode's input; this mode takes none".into());
        }
        Ok(a)
    }
}

/// `template` with its `%04d` replaced by `counter`, four digits.
pub fn frame_path(template: &str, counter: u32) -> String {
    match template.find("%04d") {
        Some(at) => format!("{}{counter:04}{}", &template[..at], &template[at + 4..]),
        None => template.to_string(),
    }
}

/// What a display says of its surface: the extent it presents, in surface
/// pixels, and whether any of it is seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Surface {
    pub width: u32,
    pub height: u32,
    pub seen: bool,
}

/// What is still to be said of a surface, in order. A producer that hears that
/// it was hidden draws everything again when it is seen, so no change from one
/// to the other is left out while there is room; of several extents between two
/// such changes, only the last is said.
#[derive(Debug, Default)]
pub struct Surfaces(VecDeque<Surface>);

impl Surfaces {
    /// What waits at most: the last two changes, and what they are from.
    const MOST: usize = 4;

    pub fn say(&mut self, surface: Surface) {
        match self.0.back_mut() {
            Some(last) if last.seen == surface.seen => *last = surface,
            _ => self.0.push_back(surface),
        }
        // Two at a time: hidden and seen take turns.
        while self.0.len() > Self::MOST {
            self.0.drain(..2);
        }
    }

    /// Say all of `others` after what waits here.
    pub fn append(&mut self, others: &mut Surfaces) {
        for surface in others.0.drain(..) {
            self.say(surface);
        }
    }

    pub fn first(&self) -> Option<Surface> {
        self.0.front().copied()
    }

    /// The first one is said.
    pub fn said(&mut self) {
        self.0.pop_front();
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The record that states `surface`: a `SurfaceTraits` record whose viewport is
/// its extent. The surface's authority (`linux_surface_traits`) takes both from
/// it; what the display does not know (input modalities, audio) it leaves 0.
pub fn extent_record(surface: Surface, epoch: u32) -> [u8; surface_traits::EVENT_SIZE] {
    let Surface {
        width,
        height,
        seen,
    } = surface;
    let (w, h) = (width.min(0xFFFF) as u16, height.min(0xFFFF) as u16);
    surface_traits::encode(&surface_traits::Traits {
        orientation: surface_traits::orientation_for(w, h),
        size_class_w: surface_traits::size_class_for(w, surface_traits::SIZE_REGULAR),
        size_class_h: surface_traits::size_class_for(h, surface_traits::SIZE_REGULAR),
        viewport_w_px: w,
        viewport_h_px: h,
        modalities: 0,
        gamepad_count: 0,
        audio_channels: 0,
        audio_rate_hz: 0,
        epoch,
        authority: surface_traits::AUTHORITY_HOST,
        display_count: 1,
        dpr_eighths: surface_traits::DPR_1X,
        visibility: if seen {
            surface_traits::VIS_FOCUSED
        } else {
            surface_traits::VIS_HIDDEN
        },
    })
}

/// The record that states the host actions the display carries out and those
/// in force (`capture::held`): a `SurfaceTraits` CONDITIONS record. What the
/// display does not know (sound) it leaves 0, and no window has a part
/// covered by the screen's shape.
pub fn actions_record(held: u8, epoch: u32) -> [u8; surface_traits::EVENT_SIZE] {
    surface_traits::encode_conditions(&surface_traits::Conditions {
        offered: crate::capture::OFFERED,
        held,
        epoch,
        ..surface_traits::Conditions::default()
    })
}
