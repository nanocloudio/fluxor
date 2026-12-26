//! What the display is asked to be: its argument, its channels, and the
//! records it states of itself.

use fluxor_abi::contracts::input::{key, pointer, surface_traits, text};
use fluxor_abi::contracts::video_placement;

/// The lane channels, in table order: each carries one port of the
/// display's (`modules/platform/linux/linux_display/manifest.toml`'s
/// `[host_provider]`, which states the same table).
pub mod ch {
    /// `pixels` in.
    pub const PIXELS: usize = 0;
    /// `tree` in.
    pub const TREE: usize = 1;
    /// `pointer` out.
    pub const POINTER: usize = 2;
    /// `keys` out.
    pub const KEYS: usize = 3;
    /// `text` out.
    pub const TEXT: usize = 4;
    /// `traits` out: the extent presented.
    pub const TRAITS: usize = 5;
    /// `placement` in: where the layers lie under `pixels`.
    pub const PLACEMENT: usize = 6;
    /// `layer0` in, and the layers after it.
    pub const LAYER0: usize = 7;
}

/// The `layer<N>` ports: the raster inputs of a picture the display can show
/// under it.
pub const LAYERS: usize = 4;

/// The most of the `pixels` stream one lane record carries.
pub const PIXELS_PIECE: usize = 256 * 1024;

/// The most of the `tree` stream one lane record carries.
pub const TREE_PIECE: usize = 64 * 1024;

/// The channel table this provider states in its `HELLO`.
pub fn ports() -> String {
    let raster = format!("VideoRaster:bytes:{PIXELS_PIECE}");
    let fixed = format!(
        "{raster};AccessibilityTree:bytes:{TREE_PIECE};\
         PointerEvents:bytes:{};KeyEvents:bytes:{};TextEvents:bytes:{};SurfaceTraits:bytes:{};\
         VideoPlacement:bytes:{}",
        pointer::EVENT_SIZE,
        key::EVENT_SIZE,
        text::MAX_RECORD,
        surface_traits::EVENT_SIZE,
        video_placement::RECORD_SIZE,
    );
    let layers = vec![raster; LAYERS].join(";");
    format!("{fixed};{layers}")
}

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

/// Which of the display's ports the graph wired.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wired {
    pub tree: bool,
    pub pointer: bool,
    pub keys: bool,
    pub text: bool,
    pub traits: bool,
    pub placement: bool,
    /// Which `layer<N>` ports.
    pub layers: [bool; LAYERS],
}

/// The provider's argument, as the composer writes it from the instance's
/// params (`mode`, `path`, `width`, `height`, `scale`) and the ports the
/// graph wired (`wired`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Args {
    pub mode: Mode,
    /// The file mode's path; `%04d` in it is the frame's number.
    pub path: String,
    pub width: u32,
    pub height: u32,
    pub scale: u32,
    pub wired: Wired,
    /// Headless mode's input script, a file; empty for none.
    pub events: String,
}

impl Args {
    pub fn parse(text: &str) -> Result<Args, String> {
        let mut a = Args {
            mode: Mode::File,
            path: String::new(),
            width: 480,
            height: 480,
            scale: 1,
            wired: Wired::default(),
            events: String::new(),
        };
        for (k, v) in fluxor_contracts::provider_args::parse(text)? {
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
                "wired" => {
                    for port in v.split(',').filter(|p| !p.is_empty()) {
                        match port {
                            "pixels" => {}
                            "tree" => a.wired.tree = true,
                            "pointer" => a.wired.pointer = true,
                            "keys" => a.wired.keys = true,
                            "text" => a.wired.text = true,
                            "traits" => a.wired.traits = true,
                            "placement" => a.wired.placement = true,
                            other => {
                                let layer = other
                                    .strip_prefix("layer")
                                    .and_then(|n| n.parse::<usize>().ok())
                                    .and_then(|n| a.wired.layers.get_mut(n));
                                match layer {
                                    Some(wired) => *wired = true,
                                    None => {
                                        return Err(format!("`wired` names {other:?}, no port"))
                                    }
                                }
                            }
                        }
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
        if a.wired.layers.contains(&true) && !a.wired.placement {
            return Err(
                "a `layer` is wired and `placement`, which says where it lies, is not".into(),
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

/// The record that states the extent the display presents: a
/// `SurfaceTraits` record whose viewport is `width` x `height`. The
/// surface's authority (`linux_surface_traits`) takes the viewport from it;
/// what the display does not know (input modalities, audio) it leaves 0.
pub fn extent_record(width: u32, height: u32, epoch: u32) -> [u8; surface_traits::EVENT_SIZE] {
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
        visibility: surface_traits::VIS_FOCUSED,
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
