//! `fluxor-provider-window`: serve a graph's display on the lane the
//! runtime started it with.
//!
//! `pixels` records arrive whole and are composed into the retained
//! picture; a frame's regions are shown together at its last one. A record
//! the raster contract refuses is counted and skipped, and the picture
//! stays as last presented. Each presented frame goes where `mode` says: a
//! window, a PPM file named by `path` (`%04d` the frame number), or
//! nowhere; headless, to a PPM file when `path` names one. The extent
//! presented goes up on `traits` once at the start and whenever a window's
//! (or the headless script's) changes.
//!
//! Headless, the `events` script stands in for the window as the input
//! source: its pointer, key and text records are the ones a window would
//! send for the same input.
//!
//! In window mode the window is an input source: pointer, key and text
//! records go up as the window reports them, positions in surface pixels;
//! a refused record waits in its queue. The `tree` stream places the
//! window's input method at the focused editable node, or turns it off, and
//! says which nodes capture the mouse when they are clicked.

#![allow(
    unsafe_code,
    reason = "the window thread wakes the serve loop through an eventfd: read and write on a \
              raw descriptor have no safe std equivalent"
)]

mod window;

use std::path::Path;
use std::time::Duration;

use fluxor_host_lane::input_queue::RecordQueue;
use fluxor_host_lane::provider::{self, Call, Handler, Identity, Outbox, Poll, Provider, Wake};
use fluxor_host_lane::ring::Push;
use fluxor_provider_window::capture::CaptureNode;
use fluxor_provider_window::display::{self, ch, Args, Mode};
use fluxor_provider_window::display_surface::{Picture, RasterSink};
use fluxor_provider_window::ime_target::{Area, ImeTarget};

use window::WindowBackend;

struct Display {
    args: Args,
    sink: RasterSink,
    frame_counter: u32,
    /// A file that could not be written stops the file mode.
    failed: bool,
    /// The accessibility tree followed for the input method and the nodes
    /// that capture the mouse, when `tree` is wired, and what was last handed
    /// to the window of each.
    ime: Option<ImeTarget>,
    ime_area: Option<Area>,
    captures: Vec<CaptureNode>,
    window: Option<WindowBackend>,
    /// Headless mode's input script, being played.
    script: Option<fluxor_provider_window::events::Player>,
    /// Records refused by a full ring, sent again on the next pass.
    pointer: RecordQueue,
    keys: RecordQueue,
    text: RecordQueue,
    /// The extent to state on `traits`, not yet sent.
    extent: Option<(u32, u32)>,
    extent_epoch: u32,
}

impl Display {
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
                // it to present.
                let mut sink = std::mem::replace(&mut self.sink, RasterSink::new(0, 0));
                sink.feed(
                    rec,
                    |picture| self.present(picture),
                    |fault, refused| {
                        if refused.is_power_of_two() {
                            fluxor_host_lane::warn!(
                                "raster record refused ({fault:?}); \
                                 {refused} refused so far"
                            );
                        }
                    },
                );
                self.sink = sink;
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
                let captures = ime.captures();
                if captures != self.captures {
                    if let Some(w) = self.window.as_ref() {
                        w.set_captures(captures.clone());
                    }
                    self.captures = captures;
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
                    captures: &self.captures,
                    pointer: &mut self.pointer,
                    keys: &mut self.keys,
                    text: &mut self.text,
                    extent: &mut self.extent,
                },
            );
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
            });
        }
        if let Some((w, h)) = self.extent {
            if !self.args.wired.traits {
                self.extent = None;
            } else {
                let epoch = self.extent_epoch.wrapping_add(1);
                match out.send(ch::TRAITS, &display::extent_record(w, h, epoch)) {
                    Err(Push::Full) => {}
                    _ => {
                        self.extent = None;
                        self.extent_epoch = epoch;
                        moved = true;
                    }
                }
            }
        }
        let drained = relay(&mut self.pointer, ch::POINTER, out)
            & relay(&mut self.keys, ch::KEYS, out)
            & relay(&mut self.text, ch::TEXT, out);
        if !drained || self.extent.is_some() {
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
        sink: RasterSink::new(display::MAX_EXTENT, display::MAX_EXTENT),
        frame_counter: 0,
        failed: false,
        ime: args.wired.tree.then(ImeTarget::new),
        ime_area: None,
        captures: Vec::new(),
        window,
        script,
        pointer: RecordQueue::default(),
        keys: RecordQueue::default(),
        text: RecordQueue::default(),
        extent: Some((args.width, args.height)),
        extent_epoch: 0,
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
