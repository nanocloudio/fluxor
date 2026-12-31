//! The pictures this provider draws into and a display shows
//! (`fluxor_contracts::host_lane::link`): who holds each, what is said of
//! them on the link, and what the device thread is asked to do with them.
//!
//! # The trial
//!
//! On every fresh link the path is tried first. A small picture is made and
//! handed over; once the display has opened it and given it back, the device
//! thread draws in it what both sides know every pixel to be, and the
//! display compares. The log says what came of it, and the device advertises
//! the hand-off by it ([`Scanout::presents`]).
//!
//! # A frame
//!
//! The export of a frame is ready once the frame is drawn, and with it all
//! that were asked for before it ([`GpuDevice::advance`]). It stays ready
//! until the frame is on its way ([`Scanout::export`]): it waits for the link
//! and its trial, and for a picture of the frame's size that nobody holds. The
//! device thread copies all of the frame into that one and waits for the copy.
//! Then `FILLED` says on the link where the frame is, its record goes out on
//! `scanout`, and the export has ended. The display gives the picture back
//! once it shows a newer one.
//!
//! A frame that no picture can hold, or whose size the display took no
//! picture of, goes out as its record alone. The display finds nothing for it
//! and answers `refused`, so one side judges all frames.
//!
//! # The pictures
//!
//! They are made one at a time and only when a frame needs one, up to
//! `PICTURES_MAX`; one that is free and of another size is made again. They
//! are not the client's: a reset it asks for leaves them. Their memory counts
//! against what the device may hold resident all the same, and an export
//! fails with `RESOURCE_EXHAUSTED` when there is no room for a picture and
//! none is to come back.
//!
//! Two kinds are not counted. The picture that tries the path is not, so a
//! client that holds all it may keeps its display. And one that is let go is
//! not, though its memory stays for as long as the display has it open: until
//! another picture takes its slot or the link ends, and until a newer frame
//! shows if it is the one on the screen.
//!
//! Nothing here calls the GPU. [`Ask`] is what the device thread is to do
//! and [`Answer`] what it says of it.

use std::collections::VecDeque;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use fluxor_contracts::host_lane::link::{refused, Filled, Free, Picture, Refused, PICTURES_MAX};
use fluxor_gpu_picture::Identity;
use fluxor_sdk::gpu::video_scanout::{Outcome, DISPOSITION_DROPPED, DISPOSITION_PRESENTED};
use fluxor_sdk::gpu::{
    FrameSource, GpuDevice, SurfaceSlot, FENCE_READY, FENCE_WAITING, FORMAT_BGRA8_UNORM,
    FORMAT_RGBA8_UNORM, REASON_BAD_HANDLE, REASON_RESOURCE_EXHAUSTED, SURFACE_AT_SINK,
};

use crate::provider::{Ticket, ROW_PITCH_ALIGN};

/// What a picture is: its size in pixels, and its format, one of the
/// contract's `FORMAT_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub width: u32,
    pub height: u32,
    pub format: u32,
}

/// The picture that tries the path, whose pixels are
/// `fluxor_gpu_picture::test_pixel`'s.
pub const TEST: Shape = Shape {
    width: 64,
    height: 64,
    format: FORMAT_RGBA8_UNORM,
};

/// The slot it goes in.
const TEST_SLOT: u8 = 0;

/// The lease `FILLED` gives it: no frame's.
const TEST_LEASE: u64 = 0;

/// The longest side of a picture.
const SIDE_MOST: u32 = 4096;

/// Bytes of a pixel, in either format a picture has.
const PIXEL: u64 = 4;

/// Where the pixels of a frame are, among the client's resources.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// In a buffer from `offset` on, its rows one behind the other.
    Buffer { slot: u16, offset: u64 },
    /// At the top left of one image of a texture.
    Texture { slot: u16, mip: u32, layer: u32 },
}

/// What the device thread is asked to do. `link` counts the links that ended
/// before it was asked, and comes back in the answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    /// Say which GPU and driver these are ([`Answer::Identity`]).
    Identify,
    /// Make the picture of `slot`, in place of any it has ([`Answer::Made`]).
    Make { link: u32, slot: u8, shape: Shape },
    /// Draw the test picture in the one of `slot` ([`Answer::Drawn`]).
    DrawTest { link: u32, slot: u8 },
    /// Copy a frame into the picture of `slot`, all of it
    /// ([`Answer::Filled`]).
    Fill { link: u32, slot: u8, from: Source },
    /// Let go of the picture of `slot`. Nothing answers it.
    Drop { slot: u8 },
}

/// What the device thread says of an [`Ask`].
pub enum Answer {
    /// Which GPU and driver these are; `None` when the driver shares no
    /// picture with another process.
    Identity(Option<Identity>),
    /// The picture is made: the handle of its memory, and the memory's size.
    Made {
        link: u32,
        slot: u8,
        shape: Shape,
        made: Result<(OwnedFd, u64), String>,
    },
    /// The picture is drawn, and the GPU has ended its work on it.
    Drawn {
        link: u32,
        slot: u8,
        drawn: Result<(), String>,
    },
    /// The frame is in the picture, and the GPU has ended its work on it. An
    /// error is the reason and the detail the export fails with.
    Filled {
        link: u32,
        slot: u8,
        filled: Result<(), (u16, u32)>,
    },
}

/// This process's GPU, as one to share pictures on.
#[derive(Clone, Copy)]
enum Gpu {
    /// Not open yet.
    Opening,
    /// Open, and this is what the display must have open too.
    Shares(Identity),
    /// There is none, or its driver shares none.
    Alone,
}

/// Who holds a slot, and may touch its picture.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    /// Nobody: it has no picture.
    Nobody,
    /// The device thread, which makes the picture.
    Making,
    /// The display, which opens it.
    Opening,
    /// This provider, which has nothing to draw in it.
    Provider,
    /// The device thread, which draws in it.
    Filling,
    /// The display, which shows what is in it.
    Display,
}

#[derive(Clone, Copy)]
struct Slot {
    held: Held,
    /// Of its picture, and of the one being made; meaningless without.
    shape: Shape,
    /// What is counted of its picture's memory: all of it, and nothing of the
    /// picture that tries the path. 0 without one.
    bytes: u64,
    /// While it is filled with a frame: the export's fence.
    fence: Option<Ticket>,
    /// While the display holds a frame in it: the frame's lease, and whether
    /// the display has said that it shows it.
    lease: u64,
    shown: bool,
}

impl Slot {
    const EMPTY: Slot = Slot {
        held: Held::Nobody,
        shape: TEST,
        bytes: 0,
        fence: None,
        lease: TEST_LEASE,
        shown: false,
    };
}

/// How the trial of a link's path stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Trial {
    /// It has not ended: the GPU is opening, there is no link, or one side is
    /// at work on the test picture.
    Ahead,
    /// The display read the picture as it was drawn.
    Right,
    /// It did not.
    Wrong,
}

/// An export that was admitted, until its fence ends.
#[derive(Clone, Copy)]
struct Export {
    fence: Ticket,
    surface: u16,
    shape: Shape,
    /// `None`: no picture can hold the frame.
    from: Option<Source>,
}

/// Where a frame can go.
enum Place {
    /// Into the picture of this slot.
    At(u8),
    /// Into one that is being made, or is to come back.
    Coming,
    /// Into none: there is no room to make one, and none is to come back.
    Nowhere,
}

/// A message for the display, until the link has taken it.
struct Message {
    bytes: Vec<u8>,
    handle: Option<OwnedFd>,
}

/// The pictures shared with the display `scanout` leads to, and the frames on
/// their way into them.
pub struct Scanout {
    gpu: Gpu,
    /// The display runs, and the link to it is up.
    linked: bool,
    /// The links that have ended: an answer that names another number is
    /// about a picture that is gone.
    ended: u32,
    slots: [Slot; PICTURES_MAX],
    trial: Trial,
    /// What the last trial that ended came to.
    presents: Option<bool>,
    exports: Vec<Export>,
    /// How much memory the last picture took, which its shape does not tell.
    takes: Option<(Shape, u64)>,
    /// The shape that the driver made no picture of.
    unmade: Option<Shape>,
    /// The shape that the display took no picture of.
    refused: Option<Shape>,
    /// The shape that the log last said has no picture.
    told: Option<Shape>,
    messages: VecDeque<Message>,
    /// The frames' records, each with its set, until the lane has taken them.
    records: VecDeque<Vec<u8>>,
    asks: Vec<Ask>,
    /// What the device counts resident for the pictures, and the epoch it
    /// was counted in: the end of an epoch ends its count.
    counted: u64,
    epoch: u16,
}

impl Scanout {
    /// No picture and no link yet.
    pub fn new() -> Scanout {
        Scanout {
            gpu: Gpu::Opening,
            linked: false,
            ended: 0,
            slots: [Slot::EMPTY; PICTURES_MAX],
            trial: Trial::Ahead,
            presents: None,
            exports: Vec::new(),
            takes: None,
            unmade: None,
            refused: None,
            told: None,
            messages: VecDeque::new(),
            records: VecDeque::new(),
            asks: vec![Ask::Identify],
            counted: 0,
            epoch: 0,
        }
    }

    /// Whether frames reach the display, as the last trial that ended found;
    /// `None` until one has.
    pub fn presents(&self) -> Option<bool> {
        self.presents
    }

    /// What the device thread is to do, in this order.
    pub fn asks(&mut self) -> impl Iterator<Item = Ask> + '_ {
        self.asks.drain(..)
    }

    /// The next message for the display and the handle that goes with it,
    /// until it is [`Scanout::sent`].
    pub fn message(&self) -> Option<(&[u8], Option<BorrowedFd<'_>>)> {
        let m = self.messages.front()?;
        Some((&m.bytes, m.handle.as_ref().map(AsFd::as_fd)))
    }

    /// The link has taken the message.
    pub fn sent(&mut self) {
        self.messages.pop_front();
    }

    /// The next frame's record and its set, until it is
    /// [`Scanout::frame_sent`]. It follows the messages there are: the
    /// display knows by then where the frame is.
    pub fn frame(&self) -> Option<&[u8]> {
        self.records.front().map(Vec::as_slice)
    }

    /// The lane has taken the frame's record.
    pub fn frame_sent(&mut self) {
        self.records.pop_front();
    }

    /// No adapter opened, and none will.
    pub fn no_gpu(&mut self) {
        self.gpu_is(Gpu::Alone);
    }

    /// The display runs, and knows of no picture.
    pub fn linked(&mut self) {
        self.linked = true;
        // Without a GPU to share on, every link is as the first.
        if !matches!(self.gpu, Gpu::Alone) {
            self.trial = Trial::Ahead;
            self.try_path();
        }
    }

    /// The link has ended: what was on it, and the pictures the display had
    /// open, are gone. So are the frames it had not answered, which are
    /// answered here. One whose copy is under way has not left, and waits for
    /// the next link with those behind it.
    pub fn unlinked(&mut self, dev: &mut GpuDevice<'_>) {
        self.linked = false;
        self.ended = self.ended.wrapping_add(1);
        self.messages.clear();
        self.records.clear();
        self.unmade = None;
        self.refused = None;
        self.told = None;
        for slot in (0u8..).take(PICTURES_MAX) {
            if self.slots[usize::from(slot)].held != Held::Nobody {
                self.let_go(slot);
            }
        }
        for surface in (0u16..).take(dev.t.surfaces.len()) {
            let at_sink = |s: &&SurfaceSlot| s.live && s.state == SURFACE_AT_SINK;
            let Some(s) = dev.surface(surface).filter(at_sink).copied() else {
                continue;
            };
            let dropped = Outcome {
                disposition: DISPOSITION_DROPPED,
                lease: dev.lease_for(surface),
                sequence: s.sequence,
                width: s.width,
                height: s.height,
                ..Outcome::default()
            };
            dev.scanout_outcome(&dropped.encode());
        }
        self.count(dev);
    }

    /// The display says `msg` on the link. An error is a message that does
    /// not fit what was said before it: the two sides no longer agree on who
    /// holds what.
    pub fn said(&mut self, msg: &[u8], handle: Option<OwnedFd>) -> Result<(), &'static str> {
        if handle.is_some() {
            return Err("a handle, which no message of a display's carries");
        }
        if let Some(Free { slot }) = Free::parse(msg) {
            let was = self.back(slot)?;
            if self.trial != Trial::Ahead {
                return Ok(());
            }
            if was.held == Held::Opening {
                self.slots[usize::from(slot)].held = Held::Filling;
                let link = self.ended;
                self.asks.push(Ask::DrawTest { link, slot });
            } else {
                self.trial = Trial::Right;
                self.presents = Some(true);
                fluxor_host_lane::info!(
                    "`scanout`: the display read a picture drawn here, every pixel right"
                );
            }
            return Ok(());
        }
        let Some(Refused { slot, why }) = Refused::parse(msg) else {
            return Err("a message no display sends");
        };
        let was = self.back(slot)?;
        self.let_go(slot);
        let why = match why {
            refused::OTHER_DEVICE => "it is on another GPU, or under another driver",
            refused::CANNOT_SHARE => "it can open no picture of another process",
            refused::SHAPE => "it takes no picture of that size or format",
            _ => "the picture did not arrive as it was drawn",
        };
        if self.trial == Trial::Ahead {
            self.fail(why);
            return Ok(());
        }
        // One it refuses to open is refused for its shape. The frame that
        // waits for it, and those of the same shape after it, go without.
        if was.held == Held::Opening {
            self.refused = Some(was.shape);
        }
        self.no_picture(was.shape, why);
        Ok(())
    }

    /// The display says with `rec` on `scanout_outcomes` what became of a
    /// frame.
    pub fn outcome(&mut self, rec: &[u8]) {
        let Some(o) = Outcome::decode(rec) else {
            return;
        };
        if o.disposition == DISPOSITION_PRESENTED {
            for s in &mut self.slots {
                s.shown |= s.held == Held::Display && s.lease == o.lease;
            }
        }
    }

    /// The device thread answers.
    pub fn answered(&mut self, answer: Answer, dev: &mut GpuDevice<'_>) {
        match answer {
            Answer::Identity(who) => self.gpu_is(who.map_or(Gpu::Alone, Gpu::Shares)),
            // Its picture was let go with the link it was for.
            Answer::Made { link, .. }
            | Answer::Drawn { link, .. }
            | Answer::Filled { link, .. }
                if link != self.ended => {}
            Answer::Made {
                slot, shape, made, ..
            } => match made {
                Ok((handle, bytes)) => self.made(slot, shape, handle, bytes, dev),
                Err(why) => {
                    self.slots[usize::from(slot)] = Slot::EMPTY;
                    if self.trial == Trial::Ahead {
                        self.fail(&why);
                    } else {
                        self.unmade = Some(shape);
                        self.no_picture(shape, &why);
                    }
                }
            },
            Answer::Drawn { slot, drawn, .. } => match drawn {
                Ok(()) => {
                    self.slots[usize::from(slot)].held = Held::Display;
                    let lease = TEST_LEASE;
                    self.say(&Filled { slot, lease }.encode(), None);
                }
                Err(why) => {
                    self.let_go(slot);
                    self.fail(&why);
                }
            },
            Answer::Filled { slot, filled, .. } => self.filled(slot, filled, dev),
        }
    }

    /// The export of `surface` is admitted under `fence`.
    pub(crate) fn exported(&mut self, fence: Ticket, surface: u16, dev: &GpuDevice<'_>) {
        self.exports.retain(|e| waits(e.fence, dev));
        let Some(s) = dev.surface(surface) else {
            return;
        };
        let shape = Shape {
            width: s.width,
            height: s.height,
            format: s.format,
        };
        let from = source(s);
        if let Err(why) = from {
            self.no_picture(shape, why);
        }
        self.exports.push(Export {
            fence,
            surface,
            shape,
            from: from.ok(),
        });
    }

    /// Take the export behind `fence`, whose frame is drawn, as far as it
    /// goes now. `false` when it waits, and with it those admitted after it:
    /// the display is sent the frames in their order.
    ///
    /// Its fence stays ready until the frame is on its way, so a cancel until
    /// then is one before anything ran.
    pub(crate) fn export(&mut self, fence: u16, dev: &mut GpuDevice<'_>) -> bool {
        let fence = Ticket::of(dev, fence);
        // The next one's copy may begin behind it.
        if self.slots.iter().any(|s| s.fence == Some(fence)) {
            return true;
        }
        if !self.linked || self.trial != Trial::Right || self.records.len() >= PICTURES_MAX {
            return false;
        }
        let Some(e) = self.exports.iter().find(|e| e.fence == fence).copied() else {
            dev.fail(fence.slot, REASON_BAD_HANDLE, 0);
            return true;
        };
        if self.refused != Some(e.shape) {
            self.refused = None;
        }
        let Some(from) = e.from.filter(|_| self.refused.is_none()) else {
            // The frames being copied were admitted first.
            if self.find(|s| s.held == Held::Filling).is_some() {
                return false;
            }
            self.forward(&e, dev);
            return true;
        };
        match self.place(e.shape, dev) {
            Place::At(slot) => {
                let s = &mut self.slots[usize::from(slot)];
                s.held = Held::Filling;
                s.fence = Some(fence);
                let link = self.ended;
                self.asks.push(Ask::Fill { link, slot, from });
                true
            }
            Place::Coming => false,
            Place::Nowhere => {
                dev.fail(fence.slot, REASON_RESOURCE_EXHAUSTED, 0);
                true
            }
        }
    }

    /// Bring what `dev` counts resident in step with the pictures there are:
    /// what was let go is given back, and what outlived the epoch it was
    /// counted in is counted again. Called before anything else can take the
    /// room that a new epoch starts with.
    pub fn count(&mut self, dev: &mut GpuDevice<'_>) {
        if self.epoch != dev.epoch() {
            self.epoch = dev.epoch();
            self.counted = 0;
        }
        let bytes = self.slots.iter().map(|s| s.bytes).sum::<u64>();
        if bytes < self.counted {
            dev.release_resident(self.counted - bytes);
            self.counted = bytes;
        } else if bytes > self.counted && dev.reserve_resident(bytes - self.counted).is_ok() {
            self.counted = bytes;
        }
    }

    fn gpu_is(&mut self, gpu: Gpu) {
        self.gpu = gpu;
        if matches!(gpu, Gpu::Alone) {
            self.fail("there is no GPU here whose driver shares pictures");
        } else {
            self.try_path();
        }
    }

    /// Begin the trial once there is a display to show to and a GPU to draw
    /// on.
    fn try_path(&mut self) {
        if self.linked && matches!(self.gpu, Gpu::Shares(_)) {
            self.make(TEST_SLOT, TEST);
        }
    }

    /// Have the device thread make the picture of `slot`, in place of any it
    /// has.
    fn make(&mut self, slot: u8, shape: Shape) {
        self.slots[usize::from(slot)] = Slot {
            held: Held::Making,
            shape,
            ..Slot::EMPTY
        };
        let link = self.ended;
        self.asks.push(Ask::Make { link, slot, shape });
    }

    /// The picture of `slot` is made: it goes to the display.
    fn made(
        &mut self,
        slot: u8,
        shape: Shape,
        handle: OwnedFd,
        bytes: u64,
        dev: &mut GpuDevice<'_>,
    ) {
        // One is asked for of no other GPU.
        let Gpu::Shares(who) = self.gpu else {
            return;
        };
        self.takes = Some((shape, bytes));
        // Nothing for the one that tries the path: whether that is right is no
        // matter of how much the client holds.
        let counted = if self.trial == Trial::Ahead { 0 } else { bytes };
        self.count(dev);
        if dev.reserve_resident(counted).is_err() {
            self.let_go(slot);
            return;
        }
        self.counted += counted;
        self.slots[usize::from(slot)] = Slot {
            held: Held::Opening,
            shape,
            bytes: counted,
            ..Slot::EMPTY
        };
        let said = Picture {
            slot,
            width: shape.width,
            height: shape.height,
            format: shape.format,
            bytes,
            device: who.device,
            driver: who.driver,
        };
        self.say(&said.encode(), Some(handle));
    }

    /// The copy into the picture of `slot` has ended: the frame goes to the
    /// display.
    fn filled(&mut self, slot: u8, filled: Result<(), (u16, u32)>, dev: &mut GpuDevice<'_>) {
        let s = &mut self.slots[usize::from(slot)];
        s.held = Held::Provider;
        let fence = s.fence.take();
        // An export that was cancelled, or ended with its epoch, sends none.
        let mut exports = self.exports.iter();
        let Some(e) = exports
            .find(|e| Some(e.fence) == fence && waits(e.fence, dev))
            .copied()
        else {
            return;
        };
        if let Err((reason, detail)) = filled {
            dev.fail(e.fence.slot, reason, detail);
            return;
        }
        let lease = dev.lease_for(e.surface);
        if self.forward(&e, dev) {
            let s = &mut self.slots[usize::from(slot)];
            s.held = Held::Display;
            s.lease = lease;
            s.shown = false;
            self.say(&Filled { slot, lease }.encode(), None);
        }
    }

    /// Send the record of the frame of `e` on its way, with the set it brings,
    /// and end the export. Answers whether it went.
    fn forward(&mut self, e: &Export, dev: &mut GpuDevice<'_>) -> bool {
        let Some(frame) = dev.forward_surface(e.surface) else {
            dev.fail(e.fence.slot, REASON_BAD_HANDLE, 0);
            return false;
        };
        let mut record = frame.to_vec();
        record.extend_from_slice(dev.surface_set(e.surface));
        self.records.push_back(record);
        dev.complete(e.fence.slot, 0);
        true
    }

    /// Where a frame of `shape` goes. Has a picture made for it when none is
    /// free and there is room for one more.
    fn place(&mut self, shape: Shape, dev: &mut GpuDevice<'_>) -> Place {
        let free = |s: &Slot| s.held == Held::Provider;
        if let Some(slot) = self.find(|s| free(s) && s.shape == shape) {
            return Place::At(slot);
        }
        // Whatever its shape, it is free before long.
        let on_its_way = |s: &Slot| matches!(s.held, Held::Making | Held::Opening);
        if self.find(on_its_way).is_some() {
            return Place::Coming;
        }
        let slot = self
            .find(free)
            .or_else(|| self.find(|s| s.held == Held::Nobody));
        if let Some(slot) = slot {
            if self.unmade != Some(shape) && self.fits(slot, shape, dev) {
                self.make(slot, shape);
                return Place::Coming;
            }
        }
        // The display gives a picture back for a newer one. When it holds
        // only one and shows that, nothing newer is behind it, and it stays.
        let at_display = |s: &&Slot| s.held == Held::Display;
        let coming = self.find(|s| s.held == Held::Filling).is_some()
            || self.slots.iter().filter(at_display).count() > 1
            || self.slots.iter().filter(at_display).any(|s| !s.shown);
        if coming {
            return Place::Coming;
        }
        // The next export asks the driver again.
        self.unmade = None;
        Place::Nowhere
    }

    /// Whether there is room for a picture of `shape` in `slot`, in place of
    /// any it has. If it takes that, the other free ones are let go, which are
    /// of other shapes.
    fn fits(&mut self, slot: u8, shape: Shape, dev: &mut GpuDevice<'_>) -> bool {
        // No picture takes less than its pixels.
        let pixels = u64::from(shape.width) * u64::from(shape.height) * PIXEL;
        let known = self.takes.filter(|(of, _)| *of == shape);
        let bytes = known.map_or(pixels, |(_, bytes)| bytes);
        let own = self.slots[usize::from(slot)].bytes;
        if bytes <= room(dev) + own {
            return true;
        }
        for other in (0u8..).take(PICTURES_MAX) {
            if other != slot && self.slots[usize::from(other)].held == Held::Provider {
                self.let_go(other);
            }
        }
        self.count(dev);
        bytes <= room(dev) + own
    }

    fn find(&self, is: impl Fn(&Slot) -> bool) -> Option<u8> {
        let mut slots = (0u8..).zip(&self.slots);
        slots.find(|(_, s)| is(s)).map(|(slot, _)| slot)
    }

    /// The display's turn with `slot` ends. Answers the slot as it was.
    fn back(&mut self, slot: u8) -> Result<Slot, &'static str> {
        let s = &mut self.slots[usize::from(slot)];
        let was = *s;
        if !matches!(was.held, Held::Opening | Held::Display) {
            return Err("an answer about a picture the display does not hold");
        }
        s.held = Held::Provider;
        // Memory may have come back with it.
        self.unmade = None;
        Ok(was)
    }

    /// Forget the picture of `slot`. The device thread, which may still be at
    /// work on it, drops it after that.
    fn let_go(&mut self, slot: u8) {
        self.slots[usize::from(slot)] = Slot::EMPTY;
        self.asks.push(Ask::Drop { slot });
    }

    fn say(&mut self, bytes: &[u8], handle: Option<OwnedFd>) {
        self.messages.push_back(Message {
            bytes: bytes.to_vec(),
            handle,
        });
    }

    /// The trial has ended without a right picture at the display.
    fn fail(&mut self, why: &str) {
        self.trial = Trial::Wrong;
        self.presents = Some(false);
        fluxor_host_lane::warn!("`scanout`: no picture drawn here reaches the display: {why}");
    }

    /// Frames of `shape` have no picture, and why. Said once, and not for
    /// each of them.
    fn no_picture(&mut self, shape: Shape, why: &str) {
        if self.told != Some(shape) {
            self.told = Some(shape);
            let Shape {
                width,
                height,
                format,
            } = shape;
            fluxor_host_lane::warn!(
                "`scanout`: a frame of {width}x{height} in format {format} has no picture: {why}"
            );
        }
    }
}

/// Whether the request `fence` is of waits still, and has not ended.
fn waits(fence: Ticket, dev: &GpuDevice<'_>) -> bool {
    dev.fence(fence.slot).is_some_and(|f| {
        f.generation == fence.generation && matches!(f.state, FENCE_WAITING | FENCE_READY)
    })
}

/// What `dev` may hold resident beside what it does.
fn room(dev: &GpuDevice<'_>) -> u64 {
    let most = dev.limits.max_resident_bytes;
    most.saturating_sub(dev.resident_bytes())
}

/// Where the pixels of the frame `s` are, or why no picture can hold them: a
/// copy on the device converts nothing, and takes a buffer's rows only at the
/// pitch the capability record states.
fn source(s: &SurfaceSlot) -> Result<Source, &'static str> {
    if s.format != FORMAT_RGBA8_UNORM && s.format != FORMAT_BGRA8_UNORM {
        return Err("rgba8unorm and bgra8unorm are shown");
    }
    if s.width > SIDE_MOST || s.height > SIDE_MOST {
        return Err("a side is 4096 at most");
    }
    let slot = s.resource;
    match s.source {
        FrameSource::Buffer if !s.stride.is_multiple_of(ROW_PITCH_ALIGN) => {
            Err("a row of it in its buffer is no multiple of 256 bytes")
        }
        FrameSource::Buffer => Ok(Source::Buffer {
            slot,
            offset: s.offset,
        }),
        FrameSource::Image { mip, layer } => Ok(Source::Texture {
            slot,
            mip: mip.into(),
            layer,
        }),
        FrameSource::TextureBytes => Err("it is a run of a texture's bytes, and no image of it"),
        FrameSource::LargerThanImage => Err("it is larger than its texture"),
    }
}
