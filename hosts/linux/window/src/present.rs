//! What a display shows, and when: the pictures of [`Stage`] and those of the
//! GPU providers ([`Pictures`]), changed by what is asked of it ([`Ask`]), and
//! what those who asked are told ([`Said`]).
//!
//! A display that has no refreshes shows each change at once and by itself
//! ([`Present::show_next`]), so that each has its file. A window shows at a
//! refresh what is due by then, put together once ([`Present::refresh`]). It
//! may be on another thread than the one that asks, so everything asked is
//! whole and waits in [`Asks`].
//!
//! # When a window shows a frame
//!
//! A frame with no time shows at the next refresh, and each of them gets one.
//! It is newer than those with a time that wait before it, which are dropped
//! once it is shown. Which refresh a frame with a time shows at is the
//! [`Pacer`]'s to say, and it goes by the time between refreshes, so it hears of
//! nothing else: a window that has rested redraws as soon as it is asked to, at
//! no refresh. Only a picture put up brings the next refresh, so while such a
//! frame waits what shows is put up again at each. Where there are none, a
//! hidden window's say, one that a later one overtakes is dropped
//! ([`Present::overtaken`]).
//!
//! # A picture that comes late
//!
//! A picture that completes on `pixels` while a frame of GPU input 0 waits is
//! the older of the two. It shows if that frame does not.

use std::collections::VecDeque;
use std::os::fd::OwnedFd;

use fluxor_abi::contracts::video_scanout::Outcome;
use fluxor_sdk::video::scanout::Pacer;

use crate::display::{gpu_port, GPU_INPUTS, LAYERS};
use crate::display_surface::Picture;
use crate::frames::{Answer, Arrived, Counts, Ended, Gpu, Pictures, Placed};
use crate::stage::{Paired, Stage, Whole};

/// Something the display is to show, or to know of a GPU provider.
pub enum Ask {
    /// The next picture of `pixels`. `behind`: a frame of GPU input 0 came
    /// before it completed and is still to be asked for.
    Pixels { picture: Paired, behind: bool },
    /// The next picture of layer `at`.
    Layer { at: usize, picture: Whole },
    /// The next frame of GPU input `k`. What its provider said before it was
    /// asked for ahead of it.
    Frame { k: usize, frame: Arrived },
    /// What the provider at the link `at` says, with what came with it.
    Peer {
        at: u8,
        msg: Vec<u8>,
        handle: Option<OwnedFd>,
    },
    /// The provider at `at` has gone, and with it `forgotten` frames that were
    /// not asked for.
    Unlinked { at: u8, forgotten: u64 },
}

/// What was asked and is still to be taken, in order.
#[derive(Default)]
pub struct Asks(VecDeque<Ask>);

impl Asks {
    /// Ask `ask`. A picture that came as bytes takes the place of the one
    /// before it on its port, which nobody will see, so of each port no more
    /// than one waits between two frames.
    pub fn push(&mut self, ask: Ask) {
        let ask = match ask {
            Ask::Pixels { picture, behind } => {
                // One on the other side of a frame is not between the same two.
                let near = |a: &Ask| matches!(a, Ask::Pixels { .. } | Ask::Frame { k: 0, .. });
                let alike = |a: &Ask| matches!(a, Ask::Pixels { behind: b, .. } if *b == behind);
                let last = self.0.iter().rposition(near);
                let last = last.filter(|&i| self.0.get(i).is_some_and(alike));
                let before = match last.and_then(|i| self.0.remove(i)) {
                    Some(Ask::Pixels { picture, .. }) => Some(picture),
                    _ => None,
                };
                let picture = picture.instead_of(before);
                Ask::Pixels { picture, behind }
            }
            Ask::Layer { at, picture } => {
                let same = |a: &Ask| matches!(a, Ask::Layer { at: b, .. } if *b == at);
                if let Some(i) = self.0.iter().position(same) {
                    self.0.remove(i);
                }
                Ask::Layer { at, picture }
            }
            other => other,
        };
        self.0.push_back(ask);
    }

    pub fn pop(&mut self) -> Option<Ask> {
        self.0.pop_front()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// What became of something asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    /// For the provider at the link `at`, if it is still the one it had after
    /// `link` others.
    Answer { at: u8, link: u32, answer: Answer },
    /// A frame of GPU input `k` has ended. `None`: its provider has gone, and
    /// answers for it itself.
    Ended { k: usize, outcome: Option<Outcome> },
}

/// What [`Present::show_next`] came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shown {
    /// What shows is what it was.
    Nothing,
    /// The GPU has put together what shows.
    ByGpu,
    /// The processor has: [`Present::picture`].
    ByProcessor,
}

/// Until when a window rests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rest {
    /// It is to be drawn as soon as it can be.
    pub draw: bool,
    /// When it is to look again although nothing came.
    pub at: Option<u64>,
}

/// How far off, in microseconds, the moment of a frame is for a window to rest
/// until half of this before it. Nearer than that it draws at each refresh, and
/// the [`Pacer`] learns how long one is.
const FAR_US: u64 = 200_000;

/// No file is written of what a window shows.
type NoFile = fn(u32, u32, &[u8]) -> Result<(), String>;
const NO_FILE: Option<NoFile> = None;

/// The frames of a GPU input that wait to be shown, oldest first.
#[derive(Default)]
struct Input {
    waiting: VecDeque<Arrived>,
    pacer: Pacer,
}

impl Input {
    /// The times of the frames that wait, up to the first without one.
    fn times(&self) -> Vec<u64> {
        self.waiting.iter().map_while(Arrived::time).collect()
    }
}

/// A frame that is due.
struct Due {
    k: usize,
    frame: Arrived,
    /// How many of those that wait it overtakes once it is shown.
    overtakes: usize,
    /// A late picture is on the stage where this one goes.
    late: bool,
}

/// What a display shows. `G` is the GPU it puts that together on.
pub struct Present<G: Gpu> {
    stage: Stage,
    pictures: Pictures<G>,
    /// By the place of the link, how many providers there have gone.
    links: Vec<u32>,
    inputs: [Input; GPU_INPUTS],
    /// The newest picture that completed on `pixels` behind a frame of input 0.
    late: Option<Paired>,
    /// The stage has changed since it was last put together.
    fresh: bool,
    said: Vec<Said>,
    /// The inputs a set has named that no layer is for, as last reported.
    unknown: u16,
    /// Frames that were not shown, and changes of the pictures that came as
    /// bytes that were not put together.
    unshown: u32,
    uncomposed: u32,
}

impl<G: Gpu> Present<G> {
    /// Nothing yet, of a display whose links are those of providers that draw
    /// for the GPU inputs `inputs`. `sets`: `placement` brings layers for the
    /// pictures of `pixels`. `unshown` is why no frame is shown.
    pub fn new(
        gpu: Option<G>,
        sets: bool,
        inputs: &[usize],
        unshown: Option<&'static str>,
    ) -> Self {
        Present {
            stage: match gpu {
                Some(_) => Stage::on_gpu(sets),
                None => Stage::default(),
            },
            pictures: Pictures::new(gpu, inputs, unshown),
            links: vec![0; inputs.len()],
            inputs: std::array::from_fn(|_| Input::default()),
            late: None,
            fresh: false,
            said: Vec::new(),
            unknown: 0,
            unshown: 0,
            uncomposed: 0,
        }
    }

    /// Whether a GPU puts together what shows.
    pub fn composes(&self) -> bool {
        self.pictures.composes()
    }

    /// The GPU, where one is open.
    pub fn gpu_mut(&mut self) -> Option<&mut G> {
        self.pictures.gpu_mut()
    }

    /// Why the GPU can do no more ([`Pictures::failed`]).
    pub fn failed(&self) -> Option<&str> {
        self.pictures.failed()
    }

    pub fn counts(&self) -> Counts {
        self.pictures.counts
    }

    /// The extent of what shows, once something does.
    pub fn extent(&self) -> Option<(u32, u32)> {
        self.pictures.extent(&self.stage)
    }

    /// What those who asked are to be told since this was last called.
    pub fn said(&mut self) -> Vec<Said> {
        std::mem::take(&mut self.said)
    }

    /// Take `ask`. An error is what a provider said that its link does not have
    /// ([`Pictures::message`]).
    pub fn take(&mut self, ask: Ask) -> Result<(), String> {
        match ask {
            Ask::Pixels { picture, behind } => {
                if self.composes() && (behind || !self.inputs[0].waiting.is_empty()) {
                    let before = self.late.take();
                    self.late = Some(picture.instead_of(before));
                } else {
                    self.stage.pixels(picture);
                    self.uncovered();
                }
            }
            Ask::Layer { at, picture } => self.fresh |= self.stage.layer(at, picture),
            Ask::Frame { k, frame } => {
                if let Some(input) = self.inputs.get_mut(k) {
                    input.waiting.push_back(frame);
                }
            }
            Ask::Peer { at, msg, handle } => {
                let answer = self.pictures.message(at, &msg, handle);
                let answer = answer.map_err(|why| format!("the link at {at}: {why}"))?;
                self.answer(answer.map(|answer| (at, answer)));
            }
            Ask::Unlinked { at, forgotten } => self.unlinked(at, forgotten),
        }
        Ok(())
    }

    fn unlinked(&mut self, at: u8, forgotten: u64) {
        if let Some(gone) = self.links.get_mut(usize::from(at)) {
            *gone = gone.wrapping_add(1);
        }
        self.pictures.counts.dropped += forgotten;
        let Some(k) = self.pictures.unlinked(at) else {
            return;
        };
        let Some(input) = self.inputs.get_mut(k) else {
            return;
        };
        for _ in std::mem::take(input).waiting {
            self.pictures.counts.dropped += 1;
            self.said.push(Said::Ended { k, outcome: None });
        }
        if self.raise_late(k) {
            self.uncovered();
        }
    }

    /// Whether something is still to be shown.
    pub fn waits(&self) -> bool {
        self.fresh || self.inputs.iter().any(|i| !i.waiting.is_empty())
    }

    /// Show the next thing that is still to be shown, by itself, whatever time
    /// a frame names. What a GPU put together goes to `write`
    /// ([`Pictures::show`]).
    pub fn show_next(
        &mut self,
        write: Option<impl FnOnce(u32, u32, &[u8]) -> Result<(), String>>,
    ) -> Shown {
        if std::mem::take(&mut self.fresh) {
            if self.composes() {
                return by_gpu(self.compose(write));
            }
            self.note_unknown();
            return match self.stage.picture() {
                Some(_) => Shown::ByProcessor,
                None => Shown::Nothing,
            };
        }
        let mut inputs = self.inputs.iter_mut().zip(0..);
        let next = inputs.find_map(|(input, k)| Some((k, input.waiting.pop_front()?)));
        let Some((k, frame)) = next else {
            return Shown::Nothing;
        };
        let late = self.raise_late(k);
        let ended = self.pictures.show(k, &frame, &mut self.stage, write);
        let (shown, composed) = (ended.why.is_none(), ended.composed);
        self.ended(k, ended);
        if late && !shown {
            self.uncovered();
        }
        by_gpu(composed)
    }

    /// What shows, where the processor puts it together.
    pub fn picture(&self) -> Option<Picture<'_>> {
        self.stage.picture()
    }

    /// Put together what a window shows at `now`, on the runtime's clock, into
    /// what the GPU draws into: what shows already, and each frame that is due.
    /// `refresh`: the window was asked for this picture right after it put up
    /// the one before. Whether there is something to put up.
    pub fn refresh(&mut self, now: u64, refresh: bool) -> bool {
        let mut due = Vec::new();
        for k in 0..GPU_INPUTS {
            due.extend(self.due(k, now, refresh));
        }
        if self.put(due) && !self.fresh {
            return true;
        }
        self.fresh = false;
        self.compose(NO_FILE)
    }

    /// The frame of input `k` that is due, taken from those that wait. Those
    /// that it overtakes by its time end here.
    fn due(&mut self, k: usize, now: u64, refresh: bool) -> Option<Due> {
        let input = self.inputs.get_mut(k)?;
        let untimed = input.waiting.iter().position(|f| f.time().is_none());
        if untimed.is_some() || !refresh {
            input.pacer.pause();
        }
        let (i, overtakes) = if let Some(i) = untimed {
            (i, i)
        } else {
            if !refresh || input.pacer.soon(now) {
                return None;
            }
            let times = input.times();
            let i = input.pacer.refresh(now, &times)?;
            self.overtake(k, i);
            (0, 0)
        };
        let frame = self.inputs.get_mut(k)?.waiting.remove(i)?;
        Some(Due {
            k,
            frame,
            overtakes,
            late: false,
        })
    }

    /// Put each of `due` in its place, and all of it together once. When that
    /// cannot be done each is tried by itself, so that a good one does not fall
    /// with a bad one. Whether the last thing done was to put it together.
    fn put(&mut self, due: Vec<Due>) -> bool {
        let mut placed: Vec<(Due, Placed<G::Picture>)> = Vec::new();
        for mut due in due {
            due.late |= self.raise_late(due.k);
            match self.pictures.place(due.k, &due.frame, &mut self.stage) {
                Ok(at) => placed.push((due, at)),
                Err(ended) => {
                    self.ended(due.k, ended);
                    if due.late {
                        self.uncovered();
                    }
                }
            }
        }
        if placed.is_empty() {
            return false;
        }
        let several = placed.len() > 1;
        self.fresh = false;
        let why = match self.pictures.compose(&self.stage, NO_FILE) {
            Ok(composed) => {
                for (due, at) in placed {
                    let ended = self.pictures.settle(at, &due.frame, composed);
                    self.overtake(due.k, due.overtakes);
                    self.ended(due.k, ended);
                }
                return composed;
            }
            Err(why) => why,
        };
        // What shows is to be put together again whatever comes of them.
        self.fresh = true;
        let mut undone = Vec::new();
        for (due, at) in placed.into_iter().rev() {
            self.pictures.undo(at, &mut self.stage);
            undone.push(due);
        }
        let mut drawn = false;
        while let Some(due) = undone.pop() {
            if several && self.failed().is_none() {
                drawn = self.put(vec![due]);
                continue;
            }
            let ended = self.pictures.drop_frame(due.k, &due.frame, why.clone());
            self.ended(due.k, ended);
            if due.late {
                self.uncovered();
            }
        }
        drawn
    }

    /// Drop the frames with a time that a later one has overtaken at `now`, for
    /// a window that may have had no refresh to do it at.
    pub fn overtaken(&mut self, now: u64) {
        for k in 0..GPU_INPUTS {
            let input = self.inputs.get(k);
            let overtaken = input.map(|i| i.pacer.overtaken(now, &i.times()));
            self.overtake(k, overtaken.unwrap_or(0));
        }
    }

    /// Until when a window rests that has done at `now` all it can.
    pub fn rest(&mut self, now: u64) -> Rest {
        let mut draw = self.fresh;
        let mut at: Option<u64> = None;
        let mut look = |then: u64| at = Some(at.map_or(then, |other| other.min(then)));
        for input in &mut self.inputs {
            if input.waiting.iter().any(|f| f.time().is_none()) {
                draw = true;
                continue;
            }
            let times = input.times();
            if let Some(&second) = times.get(1) {
                look(input.pacer.moment(second));
            }
            let Some(&first) = times.first() else {
                continue;
            };
            let moment = input.pacer.moment(first);
            if moment <= now.saturating_add(FAR_US) {
                draw = true;
            } else {
                input.pacer.pause();
                look(moment - FAR_US / 2);
            }
        }
        Rest { draw, at }
    }

    /// The oldest `n` frames of input `k` end: a later one has overtaken them.
    fn overtake(&mut self, k: usize, n: usize) {
        for _ in 0..n {
            let frame = self.inputs.get_mut(k).and_then(|i| i.waiting.pop_front());
            let Some(frame) = frame else {
                return;
            };
            let why = "a later one has overtaken it".to_string();
            let mut ended = self.pictures.drop_frame(k, &frame, why);
            // As it should be: the log says nothing of it.
            ended.why = None;
            self.ended(k, ended);
        }
    }

    /// A frame of input `k` is to take its place: the picture that is older
    /// than it goes on the stage first. Whether there is one.
    fn raise_late(&mut self, k: usize) -> bool {
        let late = if k == 0 { self.late.take() } else { None };
        late.is_some_and(|late| self.stage.pixels(late))
    }

    /// The picture of `pixels` on the stage is on top from here on, in place of
    /// the one GPU input 0 showed.
    fn uncovered(&mut self) {
        self.fresh = true;
        let freed = self.pictures.replaced(0);
        self.answer(freed);
    }

    /// Put together what shows. A change that cannot be is reported, at each
    /// doubling.
    fn compose(
        &mut self,
        write: Option<impl FnOnce(u32, u32, &[u8]) -> Result<(), String>>,
    ) -> bool {
        self.note_unknown();
        match self.pictures.compose(&self.stage, write) {
            Ok(composed) => composed,
            Err(why) => {
                self.uncomposed = self.uncomposed.wrapping_add(1);
                if self.uncomposed.is_power_of_two() {
                    fluxor_host_lane::warn!(
                        "a picture on `pixels` or a layer is not shown: {why}; {} not shown so far",
                        self.uncomposed
                    );
                }
                false
            }
        }
    }

    /// A frame of input `k` has ended: its slot goes back, and its producer is
    /// told.
    fn ended(&mut self, k: usize, ended: Ended) {
        self.note_unknown();
        if let Some(why) = &ended.why {
            self.unshown = self.unshown.wrapping_add(1);
            warn_unshown(k, why, self.unshown);
        }
        self.answer(ended.freed);
        let outcome = Some(ended.outcome);
        self.said.push(Said::Ended { k, outcome });
    }

    fn answer(&mut self, answer: Option<(u8, Answer)>) {
        // A GPU that failed may still read what would go back.
        let Some((at, answer)) = answer.filter(|_| self.failed().is_none()) else {
            return;
        };
        let link = self.links.get(usize::from(at)).copied().unwrap_or(0);
        self.said.push(Said::Answer { at, link, answer });
    }

    /// Say which of the inputs that no layer is for a set has named for the
    /// first time.
    fn note_unknown(&mut self) {
        let first = self.stage.unknown & !self.unknown;
        if first != 0 {
            fluxor_host_lane::warn!(
                "raster input {} is placed under the picture and does not show: this display \
                 has layer0 to layer{}",
                first.trailing_zeros(),
                LAYERS - 1
            );
            self.unknown = self.stage.unknown;
        }
    }
}

fn by_gpu(composed: bool) -> Shown {
    if composed {
        Shown::ByGpu
    } else {
        Shown::Nothing
    }
}

/// Say that a frame of GPU input `k` is not shown, and why, `unshown` of them
/// so far, at each doubling.
pub fn warn_unshown(k: usize, why: &str, unshown: u32) {
    if unshown.is_power_of_two() {
        fluxor_host_lane::warn!(
            "a frame on `{}` is not shown: {why}; {unshown} not shown so far",
            gpu_port("frames", k)
        );
    }
}
