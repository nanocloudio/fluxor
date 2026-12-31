//! `fluxor-provider-window`: serve a graph's display on the lane the
//! runtime started it with.
//!
//! `pixels` records arrive whole and are composed into the retained
//! picture; a frame's regions are shown together at its last one. A record
//! the raster contract refuses is counted and skipped, and the picture
//! stays as last presented. With `placement` wired the picture lies over
//! those on the `layer<N>` ports, and what is presented is all of them
//! together, again whenever one has a new frame. Each presented frame goes
//! where `mode` says: a window, a PPM file named by `path` (`%04d` the frame
//! number), or nowhere; headless, to a PPM file when `path` names one. The
//! extent presented goes up on `traits`, hidden at first and then seen, and
//! whenever either changes for a window (or the extent by the headless script);
//! so do the host actions a window (or the script) carries out, and those in
//! force.
//!
//! Headless, the `events` script stands in for the window as the input
//! source: its pointer, key and text records are the ones a window would
//! send for the same input.
//!
//! A GPU provider the graph links to `frames` or `frames<N>` hands over
//! pictures in GPU memory on their link: each is opened, and the one that
//! tests the path compared, on the GPU this process opens for it. With a GPU
//! open, everything that shows is put together there from the first picture
//! on, those on `pixels` and `layer<N>` too, and read back only for the file
//! it is written to. A frame on `frames` is the picture on top, as the newest
//! one on `pixels` is, and places the layers under it by the set it brings. What
//! became of each frame goes out on `outcomes`. Null mode shows no such frame,
//! nor does a display that opens no GPU: their pictures and their frames are
//! refused, and the processor puts the rest together. A GPU that fails after it
//! was opened ends the process with the reason.
//!
//! What shows and when is one set of rules (`present`), here or, for a window
//! whose own GPU draws into it, on the window's thread. What is read is put in
//! order here for both: which set goes with which picture, and whether a picture
//! of `pixels` came before a frame.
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

mod gpu;
mod screen;
mod window;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use fluxor_abi::contracts::telemetry::METRIC_COUNTER;
use fluxor_host_lane::control::{metrics, wants};
use fluxor_host_lane::input_queue::RecordQueue;
use fluxor_host_lane::link::Link;
use fluxor_host_lane::provider::{self, Call, Handler, Identity, Outbox, Poll, Provider, Wake};
use fluxor_host_lane::ring::Push;
use fluxor_provider_window::capture::ActionNode;
use fluxor_provider_window::display::{
    self, ch, Args, Mode, Surface, Surfaces, GPU_INPUTS, LAYERS,
};
use fluxor_provider_window::display_surface::{Picture, RasterSink};
use fluxor_provider_window::frames::{Answer, Arrived, Counts};
use fluxor_provider_window::ime_target::{Area, ImeTarget};
use fluxor_provider_window::present::{warn_unshown, Ask, Present, Said, Shown};
use fluxor_provider_window::stage::{Pairs, Whole};

use gpu::Gpu;
use window::WindowBackend;

/// How many frames of a GPU input are taken that have not ended: the one a
/// window shows next, and the one after it. More wait on their ring.
const FRAMES_MOST: u8 = 2;

/// A frame of a GPU input that is not judged yet.
struct Waiting {
    frame: Arrived,
    /// A pass of the serve loop has begun since it came, and with it the links
    /// were read: what its provider said of it before is known.
    known: bool,
}

/// The files of file and headless mode.
struct Files {
    /// Their name, `%04d` in it the frame's number; empty for none.
    path: String,
    /// One could not be written, which ends them.
    failed: bool,
}

impl Files {
    /// Write `picture`, frame `number`. An error is why there is no file of
    /// it.
    fn write(&mut self, number: u32, picture: Picture<'_>) -> Result<(), String> {
        if self.failed {
            return Err("an earlier file could not be written".into());
        }
        let path = display::frame_path(&self.path, number);
        write_ppm(&path, picture).map_err(|e| {
            fluxor_host_lane::error!("write {path} failed: {e}");
            self.failed = true;
            format!("{path} could not be written")
        })
    }

    /// What writes frame `number` from its width, its height and the pixels a
    /// GPU put together. `None` when no file is asked for.
    fn writer(
        &mut self,
        number: u32,
    ) -> Option<impl FnOnce(u32, u32, &[u8]) -> Result<(), String> + '_> {
        (!self.path.is_empty()).then_some(move |width: u32, height: u32, rgba: &[u8]| {
            let pixels: Vec<u32> = rgba
                .chunks_exact(4)
                .map(|p| u32::from_be_bytes([0, p[0], p[1], p[2]]))
                .collect();
            let picture = Picture {
                width: width as u16,
                height: height as u16,
                pixels: &pixels,
            };
            self.write(number, picture)
        })
    }
}

/// Where a picture that this thread shows goes, and how many have gone.
struct Output {
    mode: Mode,
    files: Files,
    frame_counter: u32,
}

impl Output {
    fn count(&mut self) {
        self.frame_counter = self.frame_counter.wrapping_add(1);
    }

    /// Show `picture`, which the processor put together, in `window` if that is
    /// the mode.
    fn show(&mut self, picture: Picture<'_>, window: Option<&WindowBackend>) {
        match self.mode {
            Mode::File | Mode::Headless => {
                if !self.files.path.is_empty() {
                    // The log has said why there is none.
                    let _ = self.files.write(self.frame_counter, picture);
                }
            }
            Mode::Null => {}
            Mode::Window => {
                if let Some(w) = window {
                    w.submit(picture);
                }
            }
        }
        self.count();
    }
}

/// Who has what shows.
enum Shows {
    Here(Box<Present<Gpu>>),
    /// The window's thread, which puts it together on the window's GPU.
    Window,
}

struct Display {
    args: Args,
    sink: RasterSink,
    /// More than one picture can show, or a GPU puts together what does.
    /// Otherwise each picture of `pixels` is what shows, as it comes.
    staged: bool,
    /// The pictures of `pixels` and their sets, and the raster streams of the
    /// layers.
    pairs: Pairs,
    layers: [RasterSink; LAYERS],
    shows: Shows,
    output: Output,
    window: Option<WindowBackend>,
    /// By the place of the link, how many providers there have gone, and what
    /// the ones that are there are still to be told.
    links: Vec<u32>,
    owed: VecDeque<(u8, Answer)>,
    /// The frame of each GPU input that is not judged yet, and how many were
    /// and have not ended.
    waiting: [Option<Waiting>; GPU_INPUTS],
    judged: [u8; GPU_INPUTS],
    /// What each GPU input's frames were answered, sent again on the next
    /// pass when a full ring refused it.
    outcomes: [RecordQueue; GPU_INPUTS],
    /// Records on the GPU inputs that are no frame's.
    unread: u32,
    /// `pixels` brought something in this pass.
    pixels_came: bool,
    /// A picture has completed on `pixels` while the frame of `frames` that is
    /// here waits.
    late: bool,
    /// The accessibility tree followed for the input method and the nodes
    /// with a host action, when `tree` is wired, and what was last handed to
    /// the window of each.
    ime: Option<ImeTarget>,
    ime_area: Option<Area>,
    actions: Vec<ActionNode>,
    /// Headless mode's input script, being played.
    script: Option<fluxor_provider_window::events::Player>,
    /// Records refused by a full ring, sent again on the next pass.
    pointer: RecordQueue,
    keys: RecordQueue,
    text: RecordQueue,
    closed: RecordQueue,
    /// The surface and the host actions in force to state on `traits`, not
    /// yet sent, and the epoch of the last record sent.
    surfaces: Surfaces,
    held: Option<u8>,
    /// The headless script's host actions in force, as last stated.
    script_held: u8,
    epoch: u32,
    /// Why the display cannot go on.
    failed: Option<String>,
}

impl Display {
    /// State on `traits` what is owed there, the surface first. Whether a
    /// record went out.
    fn state_traits(&mut self, out: &mut Outbox<'_>) -> bool {
        if !self.args.wired.traits {
            (self.surfaces, self.held) = (Surfaces::default(), None);
            return false;
        }
        let mut moved = false;
        loop {
            let epoch = self.epoch.wrapping_add(1);
            let surface = self.surfaces.first();
            let record = match (surface, self.held) {
                (Some(surface), _) => display::extent_record(surface, epoch),
                (None, Some(held)) => display::actions_record(held, epoch),
                (None, None) => break,
            };
            if matches!(out.send(ch::TRAITS, &record), Err(Push::Full)) {
                break;
            }
            if surface.is_some() {
                self.surfaces.said();
            } else {
                self.held = None;
            }
            self.epoch = epoch;
            moved = true;
        }
        moved
    }

    /// Whether a GPU puts together what shows.
    fn composes(&self) -> bool {
        match &self.shows {
            Shows::Here(present) => present.composes(),
            Shows::Window => true,
        }
    }

    /// Ask `ask` of who has what shows. Here all of it is done at once.
    fn ask(&mut self, ask: Ask) {
        let Shows::Here(present) = &mut self.shows else {
            if let Some(window) = &self.window {
                window.ask(ask);
            }
            return;
        };
        if self.failed.is_some() {
            return;
        }
        if let Err(why) = present.take(ask) {
            self.failed = Some(why);
            return;
        }
        while present.waits() {
            let write = self.output.files.writer(self.output.frame_counter);
            match present.show_next(write) {
                Shown::Nothing => {}
                Shown::ByGpu => self.output.count(),
                Shown::ByProcessor => {
                    if let Some(picture) = present.picture() {
                        self.output.show(picture, self.window.as_ref());
                    }
                }
            }
        }
        let said = present.said();
        self.hear(said);
    }

    /// Owe what became of something asked to those it is for.
    fn hear(&mut self, said: Vec<Said>) {
        for said in said {
            match said {
                Said::Answer { at, link, answer } => {
                    // Not one for a provider that has gone: a slot of the next
                    // one is another.
                    if self.links.get(usize::from(at)) == Some(&link) {
                        self.owed.push_back((at, answer));
                    }
                }
                Said::Ended { k, outcome } => {
                    self.judged[k] = self.judged[k].saturating_sub(1);
                    if let Some(outcome) = outcome.filter(|_| self.args.wired.outcomes[k]) {
                        self.outcomes[k].push(&outcome.encode());
                    }
                }
            }
        }
    }

    /// Ask for the pictures of `pixels` that wait for nothing more. One that
    /// completes while a frame waits here is the older of the two.
    fn ask_pixels(&mut self) {
        while let Some(picture) = self.pairs.next_pair() {
            let behind = self.waiting[0].is_some();
            self.late |= behind && self.composes();
            self.ask(Ask::Pixels { picture, behind });
        }
    }

    /// Judge the frames that wait: ask for each once the links were read after
    /// it came, and for one of `frames` once `pixels` has brought nothing and no
    /// picture waits for its set, as a picture there is older. Whether one was
    /// asked for, or may be in the next pass.
    fn judge(&mut self) -> bool {
        let pixels_came = std::mem::take(&mut self.pixels_came);
        let mut moved = false;
        for k in 0..GPU_INPUTS {
            let Some(mut waiting) = self.waiting[k].take() else {
                continue;
            };
            let behind_pixels = k == 0 && (pixels_came || self.pairs.waits());
            if waiting.known && !behind_pixels {
                self.judged[k] += 1;
                self.late &= k != 0;
                let frame = waiting.frame;
                self.ask(Ask::Frame { k, frame });
                moved = true;
                continue;
            }
            // What `pixels` brought is asked about once more. A set that is
            // still to come wakes the loop itself.
            moved |= !waiting.known || (k == 0 && pixels_came);
            waiting.known = true;
            self.waiting[k] = Some(waiting);
            if self.late {
                // It is on top of the frames of the layers.
                break;
            }
        }
        moved
    }

    /// Tell the GPU providers what they are owed. What a link does not take
    /// now is said on a later pass; what is for a provider that has gone,
    /// never: `unlinked` is next. Whether all of it was said.
    fn tell_peers(&mut self, out: &Outbox<'_>) -> bool {
        use std::io::ErrorKind::{BrokenPipe, ConnectionReset, NotConnected};
        while let Some((at, answer)) = self.owed.front() {
            if let Err(e) = out.peer_send(*at, &answer.encode(), None) {
                if !matches!(e.kind(), BrokenPipe | ConnectionReset | NotConnected) {
                    return false;
                }
            }
            self.owed.pop_front();
        }
        true
    }

    /// Note that a set of layers does not read.
    fn refused_set(&mut self) {
        warn_refused("set of layers", "", self.pairs.refused);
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

/// The GPU input whose frames channel `i` carries.
fn gpu_input(i: usize) -> Option<usize> {
    i.checked_sub(ch::FRAMES).filter(|&k| k < GPU_INPUTS)
}

/// The GPU the pictures of `args`' GPU providers are opened on. `None` when
/// no provider is linked or no frame is shown, and where none opens, which the
/// log then says: each picture is refused. A window's opens with it.
fn open_gpu(args: &Args) -> Option<Gpu> {
    let elsewhere = args.mode == Mode::Window;
    if args.peers.is_empty() || elsewhere || display::unshown(args.mode).is_some() {
        return None;
    }
    match Gpu::open() {
        Ok(gpu) => Some(gpu),
        Err(why) => {
            fluxor_host_lane::warn!("no picture of a GPU provider can be opened: {why}");
            None
        }
    }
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

    fn takes(&self, i: usize) -> bool {
        // A frame waits on its ring until those before it are answered.
        gpu_input(i).is_none_or(|k| {
            self.waiting[k].is_none() && self.judged[k] < FRAMES_MOST && self.outcomes[k].is_empty()
        })
    }

    fn metrics(&mut self, out: &mut Vec<metrics::Reading>) {
        let counts = match (&self.shows, &self.window) {
            (Shows::Here(present), _) => present.counts(),
            (Shows::Window, Some(window)) => window.counts(),
            (Shows::Window, None) => Counts::default(),
        };
        out.extend(
            counts
                .metrics()
                .into_iter()
                .zip(0u16..)
                .map(|((_, value), id)| metrics::Reading {
                    id,
                    kind: METRIC_COUNTER,
                    value,
                }),
        );
    }

    fn unlinked(&mut self, at: u8, _out: &mut Outbox<'_>) {
        self.owed.retain(|&(to, _)| to != at);
        if let Some(gone) = self.links.get_mut(usize::from(at)) {
            *gone = gone.wrapping_add(1);
        }
        // Its provider answers for a frame that waits here.
        let input = self.args.peers.get(usize::from(at)).copied();
        let forgotten = input.and_then(|k| self.waiting[k].take());
        self.late &= input != Some(0);
        self.ask(Ask::Unlinked {
            at,
            forgotten: forgotten.is_some().into(),
        });
    }

    fn peer_record(
        &mut self,
        at: u8,
        msg: &[u8],
        handle: Option<OwnedFd>,
        out: &mut Outbox<'_>,
    ) -> Result<(), &'static str> {
        let msg = msg.to_vec();
        self.ask(Ask::Peer { at, msg, handle });
        self.tell_peers(out);
        Ok(())
    }

    fn record(&mut self, i: usize, rec: &[u8], _out: &mut Outbox<'_>) {
        if let Some(k) = gpu_input(i) {
            match Arrived::decode(rec) {
                Some(frame) => {
                    if frame.spoilt {
                        self.pairs.refused = self.pairs.refused.wrapping_add(1);
                        self.refused_set();
                    }
                    self.waiting[k] = Some(Waiting {
                        frame,
                        known: false,
                    });
                }
                None => {
                    self.unread = self.unread.wrapping_add(1);
                    warn_unshown(k, "it is no frame record", self.unread);
                }
            }
            return;
        }
        match i {
            ch::PIXELS => {
                self.pixels_came = true;
                let pairs = RefCell::new(&mut self.pairs);
                let (output, window) = (&mut self.output, self.window.as_ref());
                let staged = self.staged;
                self.sink.feed(
                    rec,
                    |picture| {
                        if staged {
                            pairs.borrow_mut().picture(picture);
                        } else {
                            output.show(picture, window);
                        }
                    },
                    |fault, refused| {
                        warn_refused("raster record", &format!(" ({fault:?})"), refused);
                        pairs.borrow_mut().lost();
                    },
                );
                self.ask_pixels();
            }
            ch::PLACEMENT => {
                let refused = self.pairs.refused;
                self.pairs.placement(rec);
                if self.pairs.refused != refused {
                    self.refused_set();
                }
                self.ask_pixels();
            }
            _ if (ch::LAYER0..ch::LAYER0 + LAYERS).contains(&i) => {
                let at = i - ch::LAYER0;
                let mut came = Vec::new();
                self.layers[at].feed(
                    rec,
                    |picture| came.push(Whole::from(picture)),
                    |fault, refused| {
                        warn_refused(
                            "raster record",
                            &format!(" on layer{at} ({fault:?})"),
                            refused,
                        );
                    },
                );
                for picture in came {
                    self.ask(Ask::Layer { at, picture });
                }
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
            let mut extent = None;
            moved |= script.play(
                self.output.frame_counter,
                std::time::Instant::now(),
                self.args.wired,
                &mut fluxor_provider_window::events::Sinks {
                    actions: &self.actions,
                    pointer: &mut self.pointer,
                    keys: &mut self.keys,
                    text: &mut self.text,
                    extent: &mut extent,
                },
            );
            if let Some((width, height)) = extent {
                self.surfaces.say(Surface {
                    width,
                    height,
                    seen: true,
                });
            }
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
                self.surfaces.append(&mut input.surfaces);
                if let Some(held) = input.held.take() {
                    self.held = Some(held);
                }
                if std::mem::take(&mut input.closed) && self.args.wired.closed {
                    self.closed.push(&display::CLOSED);
                }
            });
            let said = w.said();
            moved |= !said.is_empty();
            self.hear(said);
        }
        moved |= self.pairs.read();
        self.ask_pixels();
        moved |= self.judge();
        moved |= self.state_traits(out);
        let mut drained = self.tell_peers(out)
            & relay(&mut self.pointer, ch::POINTER, out)
            & relay(&mut self.keys, ch::KEYS, out)
            & relay(&mut self.text, ch::TEXT, out)
            & relay(&mut self.closed, ch::CLOSED, out);
        for (outcomes, i) in self.outcomes.iter_mut().zip(ch::OUTCOMES..) {
            drained &= relay(outcomes, i, out);
        }
        // The next pass first: what waits for one is not to be judged by what is
        // asked here once more before the process sleeps.
        if moved {
            Poll::Busy
        } else if !drained || !self.surfaces.is_empty() || self.held.is_some() {
            Poll::Holding
        } else {
            Poll::Idle
        }
    }

    fn failed(&mut self) -> Option<String> {
        let shows = match &self.shows {
            Shows::Here(present) => present.failed().map(str::to_owned),
            Shows::Window => None,
        };
        let window = || self.window.as_ref().and_then(WindowBackend::failed);
        self.failed.take().or(shows).or_else(window)
    }
}

/// Where the runtime's clock starts, which the times of frames are on. Only a
/// window goes by them.
fn clock_origin(args: &Args) -> Result<u64, String> {
    if args.peers.is_empty() {
        return Ok(0);
    }
    provider::clock_origin_us(&provider::told()?)
}

/// Every way out returns, so what `main` holds is let go before the process
/// ends.
fn main() -> ExitCode {
    let args = match Args::parse(&provider::args()) {
        Ok(a) => a,
        Err(why) => {
            let _ = provider::unable(&format!("argument refused: {why}"));
            return ExitCode::FAILURE;
        }
    };
    let window = if args.mode == Mode::Window {
        match clock_origin(&args).and_then(|origin| WindowBackend::open(&args, origin)) {
            Ok(w) => Some(w),
            Err(why) => {
                let _ = provider::unable(&format!("window mode: {why}"));
                return ExitCode::FAILURE;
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
                return ExitCode::FAILURE;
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
    let ports = display::ports();
    let id = Identity {
        contracts: &[],
        ports: &ports,
        requires: 0,
        wants: wants::METRICS,
    };
    let mut lane = match Provider::connect(&id) {
        Ok(l) => l,
        Err(e) => {
            fluxor_host_lane::error!("{e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(link) = Link::given() {
        lane.receive_link(link);
    }
    // Opening a GPU takes a while: the runtime has heard this process by now,
    // and waits afresh for it to be ready.
    let shows = match window.as_ref().map(WindowBackend::composes) {
        Some(Err(why)) => {
            fluxor_host_lane::error!("window mode: {why}");
            return ExitCode::FAILURE;
        }
        Some(Ok(true)) => Shows::Window,
        Some(Ok(false)) | None => Shows::Here(Box::new(Present::new(
            open_gpu(&args),
            args.wired.placement,
            &args.peers,
            display::unshown(args.mode),
        ))),
    };
    let composes = match &shows {
        Shows::Here(present) => present.composes(),
        Shows::Window => true,
    };
    let mut surfaces = Surfaces::default();
    for seen in [false, true] {
        // A window says itself when it is.
        if !seen || args.mode != Mode::Window {
            surfaces.say(Surface {
                width: args.width,
                height: args.height,
                seen,
            });
        }
    }
    let mut d = Display {
        staged: composes || args.wired.placement,
        pairs: Pairs::new(args.wired.placement),
        shows,
        output: Output {
            mode: args.mode,
            files: Files {
                path: args.path.clone(),
                failed: false,
            },
            frame_counter: 0,
        },
        window,
        links: vec![0; args.peers.len()],
        owed: VecDeque::new(),
        waiting: std::array::from_fn(|_| None),
        judged: [0; GPU_INPUTS],
        outcomes: std::array::from_fn(|_| RecordQueue::default()),
        unread: 0,
        pixels_came: false,
        late: false,
        sink: if args.wired.placement {
            RasterSink::over(display::MAX_EXTENT, display::MAX_EXTENT)
        } else {
            RasterSink::new(display::MAX_EXTENT, display::MAX_EXTENT)
        },
        layers: std::array::from_fn(|_| RasterSink::new(display::MAX_EXTENT, display::MAX_EXTENT)),
        ime: args.wired.tree.then(ImeTarget::new),
        ime_area: None,
        actions: Vec::new(),
        script,
        pointer: RecordQueue::default(),
        keys: RecordQueue::default(),
        text: RecordQueue::default(),
        closed: RecordQueue::default(),
        surfaces,
        held: matches!(args.mode, Mode::Window | Mode::Headless).then_some(0),
        script_held: 0,
        epoch: 0,
        failed: None,
        args,
    };
    let served = lane.serve(&mut d);
    if let Err(e) = &served {
        fluxor_host_lane::error!("{e}");
    }
    // The runtime hears of the end first: the window's thread may still wait
    // for its window system.
    drop(lane);
    drop(d);
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
