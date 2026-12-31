//! The pictures a display's GPU providers draw into and it shows
//! (`fluxor_contracts::host_lane::link`): what each provider says of them on
//! its link, checked before anything is opened, what it is answered, and how
//! a frame that lies in one is shown.
//!
//! A GPU input has one provider and one link, and so do its pictures: a slot
//! number of one link says nothing of another. A picture the provider hands
//! over is opened, and its slot given back. The one that tests the path is
//! then compared with what the provider was to draw, pixel by pixel. A
//! picture that cannot be taken is refused with the reason and forgotten; a
//! message that is none of the link's ends the process, since the two sides
//! do not agree on what was said.
//!
//! A display that shows no frame refuses every picture, so a provider learns
//! at the first one, which tests the path, that no frame gets through, and
//! offers its own producer none.
//!
//! # A frame
//!
//! The provider says on the link which slot the frame of a lease is in, and
//! sends the frame's record on the input ([`Arrived`]). From the first of the
//! two on, this side holds the slot. [`Pictures::show`] puts what shows
//! together on the GPU and answers the frame. The slot of one that is shown is
//! held until another picture takes its place; the slot of any other goes back
//! with the answer. Frames of several inputs that show at one time are each put
//! in their place ([`Pictures::place`]), and what shows is then put together
//! once.
//!
//! A frame of input 0 is the picture on top, over the layers of the set that
//! came with it. A frame of another input is one of those layers. What a
//! provider drew last stays on the display when its link has ended, until
//! another picture takes its place there.
//!
//! # A GPU that fails
//!
//! A picture is refused for what was said of it, and a frame dropped for what
//! it asks. When the GPU itself fails neither is so, and what it was doing with
//! a picture may not have ended, so no slot goes back: nothing is asked of it
//! after that, and the process ends with the reason ([`Pictures::failed`]).
//!
//! The GPU stands behind [`Gpu`], so the rules here are exercised without
//! one.

use std::os::fd::OwnedFd;

use fluxor_abi::contracts::gpu::{FORMAT_BGRA8_UNORM, FORMAT_RGBA8_UNORM};
use fluxor_abi::contracts::video_placement::Layer;
use fluxor_abi::contracts::video_scanout::{
    placement_set, Frame, Outcome, COMPLETION_QUEUED, DISPOSITION_REFUSED, DISPOSITION_STALE,
    FRAME_LEN, TRANSFER_DEVICE_COPY,
};
use fluxor_contracts::host_lane::link::{
    self, refused, Filled, Free, Picture, Refused, PICTURES_MAX,
};
use fluxor_sdk::video::scanout::Sink;

use crate::display::{gpu_port, GPU_INPUTS, MAX_EXTENT};
use crate::stage::{Before, Open, Scene, Stage};

/// Why a [`Gpu`] did not do what it was asked to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// It cannot be done: a picture is not what was said of it, or what shows
    /// cannot be put together. Something else can.
    Asked(String),
    /// The GPU has no memory, does not answer or is lost. Its work on what it
    /// was given may not have ended.
    Gpu(String),
}

impl Fault {
    /// What it says.
    pub fn why(self) -> String {
        match self {
            Fault::Asked(why) | Fault::Gpu(why) => why,
        }
    }
}

/// The GPU the pictures are opened on.
pub trait Gpu {
    /// A picture opened. A clone is the same picture, which stays open until
    /// the last of them goes.
    type Picture: Clone;

    /// Whether this is GPU `device` under `driver`, as a `PICTURE` names
    /// them.
    fn is(&self, device: &[u8; 16], driver: &[u8; 16]) -> bool;

    /// Open the picture `said` describes, in `memory`, ready to be read once
    /// its provider has filled it. [`Fault::Asked`] says how `said` does not
    /// describe what is there. The GPU has ended its work on it when this
    /// returns, as with all of these, unless the fault is its own.
    fn open(&self, said: &Picture, memory: OwnedFd) -> Result<Self::Picture, Fault>;

    /// The pixels of `picture`, four bytes each in the order of its format,
    /// rows top to bottom with nothing between them.
    fn read(&self, picture: &Self::Picture) -> Result<Vec<u8>, Fault>;

    /// Put together what `scene` shows, at the extent of the picture on top.
    /// Answers how many bytes of pictures went to the GPU for it: those of
    /// each that came as bytes and was not there yet.
    fn compose(&mut self, scene: &Scene<'_, Self::Picture>) -> Result<u64, Fault>;

    /// The pixels last put together: red, green, blue and 255, rows top to
    /// bottom with nothing between them.
    fn composed(&self) -> Result<Vec<u8>, Fault>;
}

/// The display as its frames see it: it takes the size of each, up to the
/// largest surface there is, and its pictures by a copy on the GPU. Its
/// configuration never ends, so every frame is for generation 0.
const SINK: Sink = Sink::following(
    MAX_EXTENT as u32,
    MAX_EXTENT as u32,
    TRANSFER_DEVICE_COPY,
    0,
);

/// The side of the picture that tests the path, in pixels; its format is
/// `FORMAT_RGBA8_UNORM`.
pub const TEST_SIDE: u32 = 64;

/// The pixels of the picture that tests the path, as [`Gpu::read`] gives
/// them.
pub fn test_picture() -> Vec<u8> {
    (0..TEST_SIDE)
        .flat_map(|y| (0..TEST_SIDE).flat_map(move |x| fluxor_gpu_picture::test_pixel(x, y)))
        .collect()
}

/// What a provider is answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The slot is the provider's again.
    Free(Free),
    /// The slot's picture is forgotten, and why.
    Refused(Refused),
}

impl Answer {
    /// The message on the link.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Answer::Free(m) => m.encode().to_vec(),
            Answer::Refused(m) => m.encode().to_vec(),
        }
    }
}

/// Which side holds a slot, and may touch its picture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Turn {
    /// The provider.
    Provider,
    /// The display: the picture is the frame of this lease, not shown yet.
    Filled(u64),
    /// The display: the picture is the one shown last.
    Shown,
}

/// A picture in its slot, and what its provider said of it.
struct Held<P> {
    said: Picture,
    picture: P,
    turn: Turn,
}

/// One GPU provider's pictures.
struct Peer<P> {
    /// The input it draws for.
    input: usize,
    slots: [Option<Held<P>>; PICTURES_MAX],
}

/// A frame's record, as it came on its input.
#[derive(Clone, Debug)]
pub struct Arrived {
    frame: Frame,
    /// The layers its set places, bottom to top. `None` when it brings no set:
    /// they stay where they are.
    layers: Option<Vec<Layer>>,
    /// Its set does not read.
    pub spoilt: bool,
}

impl Arrived {
    /// `None` when `record` is no frame's and names none to answer. A set
    /// that is spoilt places nothing, and spoils only itself.
    pub fn decode(record: &[u8]) -> Option<Arrived> {
        let frame = Frame::decode(record)?;
        let records = record.get(FRAME_LEN..FRAME_LEN + frame.placement as usize)?;
        let set = placement_set(records);
        let brings = !records.is_empty();
        Some(Arrived {
            frame,
            layers: brings.then(|| set.map_or_else(Vec::new, |s| s.layers().to_vec())),
            spoilt: brings && set.is_none(),
        })
    }

    /// When it is to be seen, in microseconds on the runtime's clock. `None`:
    /// as soon as it can be.
    pub fn time(&self) -> Option<u64> {
        (self.frame.time != 0).then_some(self.frame.time)
    }
}

/// A frame that has taken its place, and what it took the place of.
pub struct Placed<P> {
    k: usize,
    /// The link and the slot its picture is in, and how it came by it.
    found: (u8, u8),
    mode: u32,
    /// What its input showed, and, of one on top, what was there.
    seen: Option<Open<P>>,
    before: Option<Before>,
    /// Whether it is seen: a layer that no set places is not.
    pub seen_now: bool,
}

/// What became of a frame.
#[derive(Debug)]
pub struct Ended {
    /// What its producer is answered.
    pub outcome: Outcome,
    /// The slot that goes back with it, and the place of the link it is of.
    pub freed: Option<(u8, Answer)>,
    /// Why it is not shown; `None` when it is.
    pub why: Option<String>,
    /// What shows was put together again with it. A layer that no set places
    /// is shown the moment one does.
    pub composed: bool,
}

/// What the frames of the GPU inputs came to since the start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub shown: u64,
    /// Those that ended without being shown.
    pub dropped: u64,
    /// Bytes of the pictures shown, which the GPU copied out of the memory
    /// that both processes have open.
    pub copied: u64,
    /// Bytes of the pictures of `pixels` and `layer<N>` that went to the GPU.
    pub uploaded: u64,
    /// Bytes read back from the GPU for files.
    pub read_back: u64,
}

impl Counts {
    /// Each by the name of its metric, in the order the module's manifest
    /// lists them.
    pub fn metrics(&self) -> [(&'static str, u64); 5] {
        [
            ("frames_shown", self.shown),
            ("frames_dropped", self.dropped),
            ("copied_bytes", self.copied),
            ("uploaded_bytes", self.uploaded),
            ("readback_bytes", self.read_back),
        ]
    }
}

/// The pictures of every GPU provider the display is linked to.
pub struct Pictures<G: Gpu> {
    /// `None`: no picture can be opened, and each is refused.
    gpu: Option<G>,
    /// Why no frame is shown; `None` when they are.
    unshown: Option<&'static str>,
    /// By the place of its link.
    peers: Vec<Peer<G::Picture>>,
    /// The picture each GPU input shows.
    seen: [Option<Open<G::Picture>>; GPU_INPUTS],
    /// Why the GPU can do no more.
    failed: Option<String>,
    pub counts: Counts,
}

impl<G: Gpu> Pictures<G> {
    /// None yet, of providers that draw for the GPU inputs `inputs`, in the
    /// order of their links. `unshown` says why their frames are not shown
    /// ([`crate::display::unshown`]).
    pub fn new(gpu: Option<G>, inputs: &[usize], unshown: Option<&'static str>) -> Self {
        Self {
            gpu,
            unshown,
            peers: inputs
                .iter()
                .map(|&input| Peer {
                    input,
                    slots: [const { None }; PICTURES_MAX],
                })
                .collect(),
            seen: [const { None }; GPU_INPUTS],
            failed: None,
            counts: Counts::default(),
        }
    }

    /// Whether a GPU puts together what shows.
    pub fn composes(&self) -> bool {
        self.gpu.is_some()
    }

    /// The GPU, where one is open.
    pub fn gpu_mut(&mut self) -> Option<&mut G> {
        self.gpu.as_mut()
    }

    /// Why the GPU can do no more, once it cannot. Nothing is asked of it from
    /// then on, and the process is to end with this.
    pub fn failed(&self) -> Option<&str> {
        self.failed.as_deref()
    }

    /// The provider at `at` says `msg`, `handle` attached to it: what it is
    /// answered, if anything. An error is a message the link does not have,
    /// or one about a slot this side holds.
    pub fn message(
        &mut self,
        at: u8,
        msg: &[u8],
        handle: Option<OwnedFd>,
    ) -> Result<Option<Answer>, &'static str> {
        if self.failed.is_some() {
            return Ok(None);
        }
        let peer = self
            .peers
            .get_mut(usize::from(at))
            .ok_or("a message from a peer that draws for no input")?;
        let answer = match msg.first() {
            Some(&link::PICTURE) => {
                let said = Picture::parse(msg).ok_or("a malformed PICTURE")?;
                let memory = handle.ok_or("a PICTURE without its handle")?;
                let gpu = match self.unshown {
                    Some(why) => Err(why),
                    None => self.gpu.as_ref().ok_or("this display has no GPU open"),
                };
                peer.take(gpu, &said, memory)?.map(Some)
            }
            Some(&link::FILLED) => {
                let said = Filled::parse(msg).ok_or("a malformed FILLED")?;
                if handle.is_some() {
                    return Err("a FILLED with a handle");
                }
                peer.filled(self.gpu.as_ref(), said)?
            }
            _ => return Err("a message no GPU provider sends"),
        };
        Ok(answer.unwrap_or_else(|why| {
            self.failed = Some(why);
            None
        }))
    }

    /// The link at `at` has ended: its pictures are let go, but for the one
    /// that shows. Answers the input its provider drew for, whose frames are to
    /// be forgotten.
    pub fn unlinked(&mut self, at: u8) -> Option<usize> {
        let peer = self.peers.get_mut(usize::from(at))?;
        peer.slots = [const { None }; PICTURES_MAX];
        Some(peer.input)
    }

    /// Show the frame `arrived` on GPU input `k`: the picture on top of
    /// `stage`, or one of the layers under it. What shows then goes to `write`
    /// as [`Pictures::compose`] hands it over, and an error of `write` is why
    /// the frame counts as not shown.
    ///
    /// The link has been read since the record came: its provider says where
    /// the frame is before it sends the record.
    pub fn show(
        &mut self,
        k: usize,
        arrived: &Arrived,
        stage: &mut Stage,
        write: Option<impl FnOnce(u32, u32, &[u8]) -> Result<(), String>>,
    ) -> Ended {
        let placed = match self.place(k, arrived, stage) {
            Ok(placed) => placed,
            Err(ended) => return ended,
        };
        let composed = if placed.seen_now {
            self.compose(stage, write)
        } else {
            Ok(false)
        };
        match composed {
            Ok(composed) => self.settle(placed, arrived, composed),
            Err(why) => {
                self.undo(placed, stage);
                self.drop_frame(k, arrived, why)
            }
        }
    }

    /// Put the frame `arrived` of GPU input `k` in its place on `stage`, once
    /// all of it holds. It is then put together with the rest, and ends with
    /// [`Self::settle`], or with [`Self::undo`] and [`Self::drop_frame`]. An
    /// error is what became of one that has no place.
    pub fn place(
        &mut self,
        k: usize,
        arrived: &Arrived,
        stage: &mut Stage,
    ) -> Result<Placed<G::Picture>, Ended> {
        let found = self.find(k, Turn::Filled(arrived.frame.lease));
        match self.try_place(k, found, arrived, stage) {
            Ok(placed) => Ok(placed),
            Err((outcome, why)) => Err(self.not_shown(found, outcome, why)),
        }
    }

    /// The frame `arrived`, which is in its place, is shown: the slot of the
    /// one its input showed goes back. `composed` is for its [`Ended`].
    pub fn settle(
        &mut self,
        placed: Placed<G::Picture>,
        arrived: &Arrived,
        composed: bool,
    ) -> Ended {
        let frame = &arrived.frame;
        let bytes = u64::from(frame.width) * u64::from(frame.height) * 4;
        self.counts.shown += 1;
        self.counts.copied += bytes;
        let before = self.find(placed.k, Turn::Shown);
        let freed = self.turn(before, Turn::Provider);
        self.turn(Some(placed.found), Turn::Shown);
        Ended {
            outcome: SINK.presented(frame, placed.mode, COMPLETION_QUEUED, bytes),
            freed,
            why: None,
            composed,
        }
    }

    /// A frame that is in its place is not shown after all: what was there
    /// before is there again. Of several, the last one placed is first.
    pub fn undo(&mut self, placed: Placed<G::Picture>, stage: &mut Stage) {
        if let Some(seen) = self.seen.get_mut(placed.k) {
            *seen = placed.seen;
        }
        if let Some(before) = placed.before {
            stage.back(before);
        }
    }

    /// The frame `arrived` of GPU input `k` ends without being shown, and `why`.
    pub fn drop_frame(&mut self, k: usize, arrived: &Arrived, why: String) -> Ended {
        let found = self.find(k, Turn::Filled(arrived.frame.lease));
        self.not_shown(found, SINK.dropped(&arrived.frame), why)
    }

    fn not_shown(&mut self, found: Option<(u8, u8)>, outcome: Outcome, why: String) -> Ended {
        self.counts.dropped += 1;
        // A GPU that failed may still read the picture.
        let over = self.failed.is_none();
        Ended {
            outcome,
            freed: self.turn(found.filter(|_| over), Turn::Provider),
            why: Some(why),
            composed: false,
        }
    }

    /// Put together what `stage` and the GPU inputs show, and hand `write` its
    /// width, its height and its pixels, as [`Gpu::composed`] gives them.
    /// Without `write` nothing is read back. `false` when there is nothing to
    /// show yet, or no GPU.
    pub fn compose(
        &mut self,
        stage: &Stage,
        write: Option<impl FnOnce(u32, u32, &[u8]) -> Result<(), String>>,
    ) -> Result<bool, String> {
        if let Some(why) = &self.failed {
            return Err(why.clone());
        }
        let (Some(gpu), Some(scene)) = (self.gpu.as_mut(), stage.scene(&self.seen)) else {
            return Ok(false);
        };
        let (width, height) = (scene.width.into(), scene.height.into());
        let done = gpu.compose(&scene).and_then(|went| {
            self.counts.uploaded += went;
            write.map(|write| Ok((write, gpu.composed()?))).transpose()
        });
        let read = done.map_err(|fault| match fault {
            Fault::Asked(why) => why,
            Fault::Gpu(why) => self.failed.insert(why).clone(),
        })?;
        if let Some((write, pixels)) = read {
            self.counts.read_back += pixels.len() as u64;
            write(width, height, &pixels)?;
        }
        Ok(true)
    }

    /// The extent of what `stage` and the GPU inputs show, once something does.
    pub fn extent(&self, stage: &Stage) -> Option<(u32, u32)> {
        let scene = stage.scene(&self.seen)?;
        Some((scene.width.into(), scene.height.into()))
    }

    /// Another picture has taken the place of the one GPU input `k` showed
    /// last: that one is let go, and its slot goes back.
    pub fn replaced(&mut self, k: usize) -> Option<(u8, Answer)> {
        *self.seen.get_mut(k)? = None;
        let shown = self.find(k, Turn::Shown);
        self.turn(shown, Turn::Provider)
    }

    /// The link and the slot of GPU input `k`'s picture whose turn is `turn`.
    fn find(&self, k: usize, turn: Turn) -> Option<(u8, u8)> {
        let (peer, at) = self.peers.iter().zip(0u8..).find(|(p, _)| p.input == k)?;
        peer.find(turn).map(|slot| (at, slot))
    }

    /// The turn of the slot `of` a link is `turn` from here on. Answers what
    /// the provider is told of it, when it is the provider's.
    fn turn(&mut self, of: Option<(u8, u8)>, turn: Turn) -> Option<(u8, Answer)> {
        let (at, slot) = of?;
        let slots = &mut self.peers.get_mut(usize::from(at))?.slots;
        slots.get_mut(usize::from(slot))?.as_mut()?.turn = turn;
        (turn == Turn::Provider).then_some((at, Answer::Free(Free { slot })))
    }

    /// Put the frame `arrived`, whose picture is in the slot `found`, in its
    /// place, or say what it is answered instead and why.
    fn try_place(
        &mut self,
        k: usize,
        found: Option<(u8, u8)>,
        arrived: &Arrived,
        stage: &mut Stage,
    ) -> Result<Placed<G::Picture>, (Outcome, String)> {
        let frame = &arrived.frame;
        let refused = |why: &str| (SINK.answer(frame, DISPOSITION_REFUSED), why.to_string());
        if let Some(why) = self.unshown {
            return Err(refused(why));
        }
        let held = found.and_then(|(at, slot)| {
            let peer = self.peers.get(usize::from(at))?;
            let held = peer.slots.get(usize::from(slot))?.as_ref()?;
            Some(((at, slot), held))
        });
        let Some((found, held)) = held else {
            return Err(refused("no picture of it was handed over"));
        };
        let mode = SINK.admit(frame).map_err(|outcome| {
            let why = if outcome.disposition == DISPOSITION_STALE {
                format!(
                    "it is {}x{} for generation {}, and this display takes a side of \
                     1..={MAX_EXTENT} for generation 0",
                    frame.width, frame.height, frame.sink_generation
                )
            } else {
                "it does not offer a copy on the GPU".to_string()
            };
            (outcome, why)
        })?;
        let said = &held.said;
        if (said.width, said.height, said.format) != (frame.width, frame.height, frame.format) {
            return Err(refused("its picture is of another size or format"));
        }
        // The picture on top places the layers. What a layer lies over is not
        // its producer's to say.
        let layer = k.checked_sub(1);
        if layer.is_some() && arrived.layers.as_ref().is_some_and(|l| !l.is_empty()) {
            return Err(refused("it places layers, and is one itself"));
        }
        let open = Open {
            picture: held.picture.clone(),
            // Neither is past `MAX_EXTENT`.
            width: said.width as u16,
            height: said.height as u16,
        };
        let on_top = || stage.frame_on_top(arrived.layers.clone(), open.width, open.height);
        let before = layer.is_none().then(on_top);
        Ok(Placed {
            k,
            found,
            mode,
            seen: self.seen[k].replace(open),
            before,
            seen_now: layer.is_none_or(|at| stage.places(at)),
        })
    }
}

impl<P> Peer<P> {
    /// The slot whose turn is `turn`.
    fn find(&self, turn: Turn) -> Option<u8> {
        let mut slots = self.slots.iter().zip(0u8..);
        slots
            .find(|(s, _)| s.as_ref().is_some_and(|h| h.turn == turn))
            .map(|(_, slot)| slot)
    }

    /// Hold the picture `said` describes in its slot, in place of the one it
    /// had: that one is gone whatever becomes of this. `gpu` may be why no
    /// picture for this input is opened. The inner error is why the GPU can do
    /// no more.
    fn take<G: Gpu<Picture = P>>(
        &mut self,
        gpu: Result<&G, &'static str>,
        said: &Picture,
        memory: OwnedFd,
    ) -> Result<Result<Answer, String>, &'static str> {
        let slot = self
            .slots
            .get_mut(usize::from(said.slot))
            .ok_or("a PICTURE for no slot")?;
        if slot.as_ref().is_some_and(|h| h.turn != Turn::Provider) {
            return Err("a PICTURE for a slot the display holds");
        }
        *slot = None;
        Ok(match open(gpu, said, memory) {
            Ok(picture) => {
                *slot = Some(Held {
                    said: *said,
                    picture,
                    turn: Turn::Provider,
                });
                Ok(Answer::Free(Free { slot: said.slot }))
            }
            Err((why, Fault::Asked(reason))) => Ok(self.refuse(said.slot, why, &reason)),
            Err((_, Fault::Gpu(why))) => Err(why),
        })
    }

    /// The slot's picture is filled: compare the one that tests the path, and
    /// hold a frame until its record has come. The inner error is as
    /// [`Self::take`]'s.
    fn filled<G: Gpu<Picture = P>>(
        &mut self,
        gpu: Option<&G>,
        said: Filled,
    ) -> Result<Result<Option<Answer>, String>, &'static str> {
        let again = self.find(Turn::Filled(said.lease)).is_some();
        let slot = usize::from(said.slot);
        let (Some(gpu), Some(Some(held))) = (gpu, self.slots.get_mut(slot)) else {
            return Err("a FILLED for a slot with no picture");
        };
        if held.turn != Turn::Provider {
            return Err("a FILLED for a slot the display holds");
        }
        if said.lease != 0 {
            if again {
                return Err("a FILLED for a frame that another slot has");
            }
            held.turn = Turn::Filled(said.lease);
            return Ok(Ok(None));
        }
        match test(gpu, held) {
            Ok(()) => {}
            Err(Fault::Asked(reason)) => {
                self.slots[slot] = None;
                let answer = self.refuse(said.slot, refused::PIXELS, &reason);
                return Ok(Ok(Some(answer)));
            }
            Err(Fault::Gpu(why)) => return Ok(Err(why)),
        }
        fluxor_host_lane::info!(
            "`{}`: a picture its GPU provider drew arrived as it was drawn",
            gpu_port("frames", self.input)
        );
        Ok(Ok(Some(Answer::Free(Free { slot: said.slot }))))
    }

    /// Say why the picture of `slot` is refused, and refuse it.
    fn refuse(&self, slot: u8, why: u8, reason: &str) -> Answer {
        let port = gpu_port("frames", self.input);
        fluxor_host_lane::warn!("`{port}`: picture {slot} refused: {reason}");
        Answer::Refused(Refused { slot, why })
    }
}

/// Open the picture `said` describes once all of it holds, or say what is
/// wrong and, unless that is the GPU, which of [`refused`] it is refused for.
fn open<G: Gpu>(
    gpu: Result<&G, &'static str>,
    said: &Picture,
    memory: OwnedFd,
) -> Result<G::Picture, (u8, Fault)> {
    let refuse = |why: u8, reason: String| Err((why, Fault::Asked(reason)));
    let Picture {
        width,
        height,
        format,
        bytes,
        ..
    } = *said;
    let gpu = match gpu {
        Ok(gpu) => gpu,
        Err(reason) => return refuse(refused::CANNOT_SHARE, reason.to_string()),
    };
    if !gpu.is(&said.device, &said.driver) {
        let reason = "it is on another GPU than this display's, or of another driver";
        return refuse(refused::OTHER_DEVICE, reason.to_string());
    }
    let side = 1..=u32::from(MAX_EXTENT);
    if !side.contains(&width) || !side.contains(&height) {
        let reason = format!("it is {width}x{height}: each side is 1..={MAX_EXTENT}");
        return refuse(refused::SHAPE, reason);
    }
    if format != FORMAT_RGBA8_UNORM && format != FORMAT_BGRA8_UNORM {
        let reason = format!("its format is {format}: rgba8unorm and bgra8unorm are shown");
        return refuse(refused::SHAPE, reason);
    }
    // No driver keeps such a picture in less than its pixels; how much more
    // it takes, only the GPU says.
    if bytes < u64::from(width) * u64::from(height) * 4 {
        let reason = format!("its memory is {bytes} bytes, too few for {width}x{height}");
        return refuse(refused::SHAPE, reason);
    }
    // Both sides are on one GPU under one driver that shares pictures, so
    // what is wrong with this one, if not the GPU, is what was said of it.
    gpu.open(said, memory)
        .map_err(|fault| (refused::SHAPE, fault))
}

/// Whether the picture `held` is the one that tests the path, as it was to
/// be drawn: an error says how it is not.
fn test<G: Gpu>(gpu: &G, held: &Held<G::Picture>) -> Result<(), Fault> {
    let Picture {
        width,
        height,
        format,
        ..
    } = held.said;
    if (width, height, format) != (TEST_SIDE, TEST_SIDE, FORMAT_RGBA8_UNORM) {
        return Err(Fault::Asked(format!(
            "it is {width}x{height} in format {format}, and the picture that tests the path is \
             {TEST_SIDE}x{TEST_SIDE} in format {FORMAT_RGBA8_UNORM}"
        )));
    }
    let (got, want) = (gpu.read(&held.picture)?, test_picture());
    if got.len() != want.len() {
        let reason = format!("{} of {} bytes were read", got.len(), want.len());
        return Err(Fault::Asked(reason));
    }
    let mut wrong = got
        .chunks_exact(4)
        .zip(want.chunks_exact(4))
        .enumerate()
        .filter(|(_, (got, want))| got != want);
    let Some((first, (got, want))) = wrong.next() else {
        return Ok(());
    };
    let side = TEST_SIDE as usize;
    Err(Fault::Asked(format!(
        "{} of its {} pixels are not as drawn, the first at {}, {}: {got:?}, not {want:?}",
        wrong.count() + 1,
        side * side,
        first % side,
        first / side
    )))
}
