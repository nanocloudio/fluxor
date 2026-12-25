//! `fluxor-provider-evdev` — the Linux host's input devices as a host
//! provider, serving four modules (the composer's `module_type` word says
//! which):
//!
//! - `linux_pointer`: Linux `input_event` records from an evdev node (or a
//!   FIFO carrying the same layout, for a run with no hardware) as pointer
//!   records (`abi::contracts::input::pointer`) on its one channel,
//!   `events`. The decoding is [`pointer`]; the argument is [`Args`].
//! - `linux_input_gamepad`: every gamepad's events as pad records in the
//!   standard layout, and the rumbles of its `feedback` input
//!   ([`gamepad`]; argument [`GamepadArgs`]).
//! - `linux_input_keyboard`: every keyboard's events as one stream of key
//!   records ([`keyboard`]; argument [`KeyboardArgs`]).
//! - `linux_surface_traits`: the surface's traits authority, the input
//!   devices present among its facts ([`surface`]; argument
//!   [`SurfaceArgs`]).
//!
//! The decoding is this library, a function of the events a device gives
//! ([`event`]); the binary holds the devices.

pub mod event;
pub mod gamepad;
pub mod keyboard;
pub mod pointer;
pub mod surface;

/// The surface authority's argument: the configured extent (`width`,
/// `height`) and the ports the graph wired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurfaceArgs {
    pub width: u16,
    pub height: u16,
    /// Whether the display's and the audio sink's records are wired.
    pub display: bool,
    pub audio: bool,
}

impl SurfaceArgs {
    pub fn parse(text: &str) -> Result<SurfaceArgs, String> {
        let mut a = SurfaceArgs {
            width: 480,
            height: 480,
            display: false,
            audio: false,
        };
        for (k, v) in fluxor_contracts::provider_args::parse(text)? {
            let px = |v: &str| {
                v.parse::<u16>()
                    .ok()
                    .filter(|n| (1..=4096).contains(n))
                    .ok_or_else(|| format!("`{k}` is not an extent of 1 to 4096: {v:?}"))
            };
            match k.as_str() {
                "width" => a.width = px(&v)?,
                "height" => a.height = px(&v)?,
                "wired" => {
                    for port in v.split(',').filter(|p| !p.is_empty()) {
                        match port {
                            "events" => {}
                            "display" => a.display = true,
                            "audio" => a.audio = true,
                            _ => return Err(format!("`wired` names {port:?}, no port")),
                        }
                    }
                }
                _ => return Err(format!("unknown argument `{k}`")),
            }
        }
        Ok(a)
    }
}

/// The channel table `linux_input_gamepad`'s provider states in its `HELLO`
/// (its `[host_provider]` states the same table): `events` out, then the
/// `feedback` input.
pub const GAMEPAD_PORTS: &str = "GamepadEvents:bytes:16;GamepadEvents:bytes:16";

/// Channel indices, in [`GAMEPAD_PORTS`] order.
pub mod gamepad_ch {
    pub const EVENTS: usize = 0;
    pub const FEEDBACK: usize = 1;
}

/// `linux_input_gamepad`'s argument.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GamepadArgs {
    /// The one device node, or FIFO of events, to read; empty for every pad.
    pub path: String,
    /// Whether `feedback` is wired: pads are then opened to be written to as
    /// well, and its end is heard.
    pub feedback: bool,
}

impl GamepadArgs {
    pub fn parse(text: &str) -> Result<GamepadArgs, String> {
        let mut a = GamepadArgs::default();
        for (k, v) in fluxor_contracts::provider_args::parse(text)? {
            match k.as_str() {
                "path" => a.path = v,
                "wired" => {
                    for port in v.split(',').filter(|p| !p.is_empty()) {
                        match port {
                            "events" => {}
                            "feedback" => a.feedback = true,
                            _ => return Err(format!("`wired` names {port:?}, no port")),
                        }
                    }
                }
                _ => return Err(format!("unknown argument `{k}`")),
            }
        }
        Ok(a)
    }
}

/// The channel table `linux_input_keyboard`'s provider states in its `HELLO`
/// (its `[host_provider]` states the same table).
pub const KEYBOARD_PORTS: &str = "KeyEvents:bytes:8";

/// `linux_input_keyboard`'s argument.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyboardArgs {
    /// The one device node, or FIFO of events, to read; empty for every
    /// keyboard.
    pub path: String,
    /// Keep each keyboard for this process alone.
    pub grab: bool,
}

impl KeyboardArgs {
    pub fn parse(text: &str) -> Result<KeyboardArgs, String> {
        let mut a = KeyboardArgs::default();
        for (k, v) in fluxor_contracts::provider_args::parse(text)? {
            match k.as_str() {
                "path" => a.path = v,
                "grab" => {
                    a.grab = match v.as_str() {
                        "0" => false,
                        "1" => true,
                        _ => return Err(format!("`grab` is 0 or 1, not {v:?}")),
                    }
                }
                "wired" => {
                    for port in v.split(',').filter(|p| !p.is_empty()) {
                        if port != "events" {
                            return Err(format!("`wired` names {port:?}, no port"));
                        }
                    }
                }
                _ => return Err(format!("unknown argument `{k}`")),
            }
        }
        Ok(a)
    }
}

/// The channel table this provider states in its `HELLO`
/// (`linux_pointer`'s `[host_provider]` states the same table).
pub const PORTS: &str = "PointerEvents:bytes:16";

/// The provider's argument, as the composer writes it from the instance's
/// params (`path`, `width`, `height`, `x_max`, `y_max`) and the ports the
/// graph wired (`wired`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Args {
    pub path: String,
    pub width: i32,
    pub height: i32,
    pub x_max: i32,
    pub y_max: i32,
}

impl Args {
    pub fn parse(text: &str) -> Result<Args, String> {
        let mut a = Args {
            path: "/dev/input/event0".into(),
            width: 960,
            height: 540,
            x_max: 0,
            y_max: 0,
        };
        for (k, v) in fluxor_contracts::provider_args::parse(text)? {
            let num = |v: &str| {
                v.parse::<u32>()
                    .ok()
                    .and_then(|n| i32::try_from(n).ok())
                    .ok_or_else(|| format!("`{k}` is not a number: {v:?}"))
            };
            match k.as_str() {
                "path" => a.path = v,
                "width" => a.width = num(&v)?,
                "height" => a.height = num(&v)?,
                "x_max" => a.x_max = num(&v)?,
                "y_max" => a.y_max = num(&v)?,
                "wired" => {
                    for port in v.split(',').filter(|p| !p.is_empty()) {
                        if port != "events" {
                            return Err(format!("`wired` names {port:?}, no port"));
                        }
                    }
                }
                _ => return Err(format!("unknown argument `{k}`")),
            }
        }
        if a.path.is_empty() {
            return Err("`path` names no device".into());
        }
        Ok(a)
    }
}
