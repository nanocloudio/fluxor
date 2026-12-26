//! `fluxor-provider-window`: serve a graph's display on the lane the
//! runtime started it with.
//!
//! `pixels` records arrive whole and are composed into the retained
//! picture; a frame's regions are shown together at its last one. A record
//! the raster contract refuses is counted and skipped, and the picture
//! stays as last presented. With `placement` wired the picture lies over
//! those on the `layer<N>` ports, and what is presented is all of them
//! together, again whenever one has a new frame. Each presented frame goes where `mode` says: a
//! window, a PPM file named by `path` (`%04d` the frame number), or
//! nowhere; headless, to a PPM file when `path` names one. The extent
//! presented goes up on `traits` once at the start and whenever a window's
//! (or the headless script's) changes; so do the host actions a window (or
//! the script) carries out, and those in force.
//!
//! Headless, the `events` script stands in for the window as the input
//! source: its pointer, key and text records are the ones a window would
//! send for the same input.
//!
//! In window mode the window is an input source: pointer, key and text
//! records go up as the window reports them, positions in surface pixels;
//! a refused record waits in its queue. The `tree` stream places the
//! window's input method at the focused editable node, or turns it off, and
//! says which nodes have a host action the window carries out when they are
//! pressed.

#![allow(
    unsafe_code,
    reason = "the window thread wakes the serve loop through an eventfd: read and write on a \
              raw descriptor have no safe std equivalent"
)]

mod window;

use std::cell::RefCell;
use std::path::Path;
use std::time::Duration;

use fluxor_host_lane::input_queue::RecordQueue;
use fluxor_host_lane::provider::{self, Call, Handler, Identity, Outbox, Poll, Provider, Wake};
use fluxor_host_lane::ring::Push;
use fluxor_provider_window::capture::ActionNode;
use fluxor_provider_window::display::{self, ch, Args, Mode, LAYERS};
use fluxor_provider_window::display_surface::{Picture, RasterSink};
use fluxor_provider_window::ime_target::{Area, ImeTarget};
use fluxor_provider_window::stage::Stage;

use window::WindowBackend;

struct Display {
    args: Args,
    sink: RasterSink,
    /// The pictures under it and how they lie, with `placement` wired, and
    /// the raster streams of the layers.
    stage: Option<Stage>,
    layers: [RasterSink; LAYERS],
    /// The inputs a set has named that no layer is for, as last reported.
    unknown: u16,
    frame_counter: u32,
    /// A file that could not be written stops the file mode.
    failed: bool,
    /// The accessibility tree followed for the input method and the nodes
    /// with a host action, when `tree` is wired, and what was last handed to
    /// the window of each.
    ime: Option<ImeTarget>,
    ime_area: Option<Area>,
    actions: Vec<ActionNode>,
    window: Option<WindowBackend>,
    /// Headless mode's input script, being played.
    script: Option<fluxor_provider_window::events::Player>,
    /// Records refused by a full ring, sent again on the next pass.
    pointer: RecordQueue,
    keys: RecordQueue,
    text: RecordQueue,
    /// The extent and the host actions in force to state on `traits`, not
    /// yet sent, and the epoch of the last record sent.
    extent: Option<(u32, u32)>,
    held: Option<u8>,
    /// The headless script's host actions in force, as last stated.
    script_held: u8,
    epoch: u32,
}

impl Display {
    /// State on `traits` what is owed there, the extent first. Whether a
    /// record went out.
    fn state_traits(&mut self, out: &mut Outbox<'_>) -> bool {
        if !self.args.wired.traits {
            (self.extent, self.held) = (None, None);
            return false;
        }
        let mut moved = false;
        while self.extent.is_some() || self.held.is_some() {
            let epoch = self.epoch.wrapping_add(1);
            let record = match (self.extent, self.held) {
                (Some((w, h)), _) => display::extent_record(w, h, epoch),
                (None, held) => display::actions_record(held.unwrap_or(0), epoch),
            };
            if matches!(out.send(ch::TRAITS, &record), Err(Push::Full)) {
                break;
            }
            if self.extent.take().is_none() {
                self.held = None;
            }
            self.epoch = epoch;
            moved = true;
        }
        moved
    }

    /// Present every picture of `stage` together.
    fn present_stage(&mut self, stage: &Stage) {
        let unknown = stage.unknown & !self.unknown;
        if unknown != 0 {
            fluxor_host_lane::warn!(
                "raster input {} is placed under the picture and does not show: this display \
                 has layer0 to layer{}",
                unknown.trailing_zeros(),
                LAYERS - 1
            );
            self.unknown = stage.unknown;
        }
        if let Some(picture) = stage.picture() {
            self.present(picture);
        }
    }

    fn present(&mut self, picture: Picture<'_>) {
        match self.args.mode {
            Mode::File | Mode::Headless => {
                if self.failed || self.args.path.is_empty() {
                    self.frame_counter = self.frame_counter.wrapping_add(1);
                    return;
                }
                let path = display::frame_path(&self.args.path, self.frame_counter);
                if let Err(e) = write_ppm(&path, picture) {
                    fluxor_host_lane::error!("write {path} failed: {e}");
                    self.failed = true;
                }
            }
            Mode::Null => {}
            Mode::Window => {
                if let Some(w) = self.window.as_ref() {
                    w.submit(picture);
                }
            }
        }
        self.frame_counter = self.frame_counter.wrapping_add(1);
    }
}

/// Say that a `what` was refused, `refused` of them so far, at each doubling.
fn warn_refused(what: &str, why: &str, refused: u32) {
    if refused.is_power_of_two() {
        fluxor_host_lane::warn!("{what} refused{why}; {refused} refused so far");
    }
}

fn write_ppm(path: &str, picture: Picture<'_>) -> std::io::Result<()> {
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, picture.to_ppm())
}

/// Send `q`'s records on channel `i` while its ring takes them.
fn relay(q: &mut RecordQueue, i: usize, out: &mut Outbox<'_>) -> bool {
    q.relay(|r| !matches!(out.send(i, r), Err(Push::Full)));
    q.is_empty()
}

impl Handler for Display {
    fn call(&mut self, _call: &Call<'_>, _out: &mut [u8]) -> (i32, usize) {
        (fluxor_abi::answer::UNKNOWN_OP, 0)
    }

    fn record(&mut self, i: usize, rec: &[u8], _out: &mut Outbox<'_>) {
        match i {
            ch::PIXELS => {
                // The sink is lent out of the state while it calls back into
                // it to present, and so is the stage.
                let mut sink = std::mem::replace(&mut self.sink, RasterSink::new(0, 0));
                let stage = RefCell::new(self.stage.take());
                sink.feed(
                    rec,
                    |picture| match stage.borrow_mut().as_mut() {
                        Some(stage) => {
                            if stage.frame(picture) {
                                self.present_stage(stage);
                            }
                        }
                        None => self.present(picture),
                    },
                    |fault, refused| {
                        warn_refused("raster record", &format!(" ({fault:?})"), refused);
                        if let Some(stage) = stage.borrow_mut().as_mut() {
                            stage.lost();
                        }
                    },
                );
                self.stage = stage.into_inner();
                self.sink = sink;
            }
            ch::PLACEMENT => {
                let Some(mut stage) = self.stage.take() else {
                    return;
                };
                let refused = stage.refused;
                if stage.placement(rec) {
                    self.present_stage(&stage);
                }
                if stage.refused != refused {
                    warn_refused("set of layers", "", stage.refused);
                }
                self.stage = Some(stage);
            }
            _ if (ch::LAYER0..ch::LAYER0 + LAYERS).contains(&i) => {
                let at = i - ch::LAYER0;
                let Some(mut stage) = self.stage.take() else {
                    return;
                };
                let mut sink = std::mem::replace(&mut self.layers[at], RasterSink::new(0, 0));
                sink.feed(
                    rec,
                    |picture| {
                        if stage.layer(at, picture) {
                            self.present_stage(&stage);
                        }
                    },
                    |fault, refused| {
                        warn_refused(
                            "raster record",
                            &format!(" on layer{at} ({fault:?})"),
                            refused,
                        );
                    },
                );
                self.layers[at] = sink;
                self.stage = Some(stage);
            }
            ch::TREE => {
                let Some(ime) = self.ime.as_mut() else {
                    return;
                };
                ime.feed(rec);
                let area = ime.area();
                if area != self.ime_area {
                    self.ime_area = area;
                    if let Some(w) = self.window.as_ref() {
                        w.set_ime(area);
                    }
                }
                let actions = ime.actions();
                if actions != self.actions {
                    if let Some(w) = self.window.as_ref() {
                        w.set_actions(actions.clone());
                    }
                    self.actions = actions;
                }
            }
            _ => {}
        }
    }

    fn wake(&self) -> Wake {
        let second = Duration::from_secs(1);
        let script = self
            .script
            .as_ref()
            .and_then(|s| s.due_in(std::time::Instant::now()));
        Wake {
            fd: self.window.as_ref().map(WindowBackend::ready_fd),
            within: script.map_or(second, |d| d.min(second)),
        }
    }

    fn poll(&mut self, out: &mut Outbox<'_>) -> Poll {
        let mut moved = false;
        if let Some(script) = self.script.as_mut() {
            moved |= script.play(
                self.frame_counter,
                std::time::Instant::now(),
                self.args.wired,
                &mut fluxor_provider_window::events::Sinks {
                    actions: &self.actions,
                    pointer: &mut self.pointer,
                    keys: &mut self.keys,
                    text: &mut self.text,
                    extent: &mut self.extent,
                },
            );
            if script.held() != self.script_held {
                self.script_held = script.held();
                self.held = Some(self.script_held);
            }
        }
        if let Some(w) = self.window.as_ref() {
            w.take(|input| {
                for (from, to) in [
                    (&mut input.pointer, &mut self.pointer),
                    (&mut input.keys, &mut self.keys),
                    (&mut input.text, &mut self.text),
                ] {
                    from.relay(|r| {
                        to.push(r);
                        moved = true;
                        true
                    });
                }
                if let Some(e) = input.extent.take() {
                    self.extent = Some(e);
                }
                if let Some(held) = input.held.take() {
                    self.held = Some(held);
                }
            });
        }
        moved |= self.state_traits(out);
        let drained = relay(&mut self.pointer, ch::POINTER, out)
            & relay(&mut self.keys, ch::KEYS, out)
            & relay(&mut self.text, ch::TEXT, out);
        if !drained || self.extent.is_some() || self.held.is_some() {
            Poll::Holding
        } else if moved {
            Poll::Busy
        } else {
            Poll::Idle
        }
    }
}

fn main() {
    let args = match Args::parse(&provider::args()) {
        Ok(a) => a,
        Err(why) => {
            let _ = provider::unable(&format!("argument refused: {why}"));
            std::process::exit(1);
        }
    };
    let window = if args.mode == Mode::Window {
        match WindowBackend::open(args.width, args.height, args.scale, args.wired) {
            Ok(w) => Some(w),
            Err(why) => {
                let _ = provider::unable(&format!("window mode: {why}"));
                std::process::exit(1);
            }
        }
    } else {
        None
    };
    let script = if args.mode == Mode::Headless && !args.events.is_empty() {
        let played = std::fs::read_to_string(&args.events)
            .map_err(|e| format!("events {}: {e}", args.events))
            .and_then(|text| fluxor_provider_window::events::parse(&text));
        match played {
            Ok(steps) => Some(fluxor_provider_window::events::Player::new(steps)),
            Err(why) => {
                let _ = provider::unable(&format!("headless mode: {why}"));
                std::process::exit(1);
            }
        }
    } else {
        None
    };
    if !matches!(args.mode, Mode::Window | Mode::Headless)
        && (args.wired.pointer || args.wired.keys || args.wired.text)
    {
        fluxor_host_lane::warn!(
            "pointer, keys and text come from the window; \
             mode={:?} sends none",
            args.mode
        );
    }
    let mut d = Display {
        sink: if args.wired.placement {
            RasterSink::over(display::MAX_EXTENT, display::MAX_EXTENT)
        } else {
            RasterSink::new(display::MAX_EXTENT, display::MAX_EXTENT)
        },
        stage: args.wired.placement.then(Stage::default),
        layers: std::array::from_fn(|_| RasterSink::new(display::MAX_EXTENT, display::MAX_EXTENT)),
        unknown: 0,
        frame_counter: 0,
        failed: false,
        ime: args.wired.tree.then(ImeTarget::new),
        ime_area: None,
        actions: Vec::new(),
        window,
        script,
        pointer: RecordQueue::default(),
        keys: RecordQueue::default(),
        text: RecordQueue::default(),
        extent: Some((args.width, args.height)),
        held: matches!(args.mode, Mode::Window | Mode::Headless).then_some(0),
        script_held: 0,
        epoch: 0,
        args,
    };
    let ports = display::ports();
    let id = Identity {
        contracts: &[],
        ports: &ports,
        requires: 0,
        wants: 0,
    };
    let mut lane = match Provider::connect(&id) {
        Ok(l) => l,
        Err(e) => {
            fluxor_host_lane::error!("{e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = lane.serve(&mut d) {
        fluxor_host_lane::error!("{e}");
        std::process::exit(1);
    }
}
