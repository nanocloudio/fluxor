//! gpu_neighbour — a second GPU client beside the one a graph is about.
//!
//! It has a provider of its own, and a display where that provider has one.
//! Each round uploads a tile, copies it over the picture and one tile of the
//! picture into a buffer on the GPU, reads that buffer back, compares every
//! byte with what was uploaded, and shows the picture. So a round that ends
//! has used each kind of thing two clients of one GPU could take from each
//! other: memory, queue, readback and display.
//!
//! The picture is made to be told from any other, and to move. It is 64 by 64
//! texels, repeated: diagonal stripes 32 texels wide which move one texel to
//! the left each round. The texel at (x, y) of round r has
//!
//!   red    224 where (x + y + r) mod 64 is below 32, else 32
//!   green  4 * ((x + r) mod 64)
//!   blue   r mod 256
//!   alpha  255
//!
//! so blue names the round, and with it every other texel. Rounds count from
//! 0, and go on counting across a lost device. `rounds` ends them, and a line
//! then says what the display made of them.
//!
//! With `traits` wired it draws for one surface: no round begins until that
//! says it is seen, or while it is hidden, and the picture has the surface's
//! size. One begins at once when the surface is seen again or has another
//! size, and when a new device is set up, also past the last of `rounds`: the
//! surface may show nothing of what was drawn before.
//!
//! A fault (`fault`, `faults`; the numbers are in the manifest) comes between
//! two rounds. The one `fault` names comes after ten rounds, when whatever
//! runs beside this module has been at it for a while.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::contracts::gpu::{self as gw, Outcome};
use abi::contracts::input::surface_traits as st;
use abi::contracts::video_scanout as vs;
use abi::wire::le;
use abi::SyscallTable;
use fluxor_abi as abi;
use fluxor_rt::*;
use fluxor_sdk::gpu::{ClientEvent, ClientResource, GpuClient, Pending, RESULT_PREFIX};

/// Texels along each side of the tile. A row of it is 256 bytes, the pitch
/// copies between buffers and textures keep to.
const TILE: u32 = 64;
const TILE_ROW: u32 = TILE * 4;
const TILE_BYTES: usize = (TILE_ROW * TILE) as usize;
/// The picture's extent, by default, at least and at most.
const SIDE: u16 = 256;
const SIDE_LEAST: u16 = 64;
const SIDE_MOST: u16 = 512;
/// Milliseconds between two rounds, by default.
const ROUND_MS: u16 = 16;

/// Its resources, by name: the tile as uploaded, the tile that came back, the
/// picture, and the two that fault 2 asks for.
const UP: u32 = 1;
const DOWN: u32 = 2;
const PICTURE: u32 = 3;
const BEYOND: u32 = 4;
const WHOLE: u32 = 5;
const RESOURCES: usize = 5;
/// What the fault's two are for: the client answers a refused buffer by its
/// usage, so it is one that no request's tag has.
const SPARE_USAGE: u32 = gw::USAGE_COPY_DST | gw::USAGE_VERTEX;

/// What a request is for: the client's tag.
const FOR_NOTHING: u32 = 0;
const FOR_ROUND: u32 = 1;
const FOR_SHOW: u32 = 2;
const FOR_RESET: u32 = 3;

/// Requests that may wait for their outcome at once.
const PENDING: usize = 32;
/// The copies of a round: every tile of the largest picture, and one back.
const TILES_MOST: usize = (SIDE_MOST as u32 / TILE * (SIDE_MOST as u32 / TILE)) as usize;
const ITEMS: usize = (TILES_MOST + 1) * gw::COPY_ITEM_LEN_BT;
/// Room an outcome may need for what it is answered with: a view asked for,
/// and a fence or a surface given back.
const ANSWER: usize = 128;
/// A round's requests at the largest, and room for the answers between them.
const OUTBOX: usize = (gw::HEADER_LEN + 24 + TILE_BYTES)
    + (gw::HEADER_LEN + 8 + ITEMS)
    + (gw::HEADER_LEN + 24)
    + 8 * ANSWER;
/// The largest outcome: a tile read back.
const INBOUND: usize = gw::HEADER_LEN + RESULT_PREFIX + TILE_BYTES;

const FAULT_NONE: u8 = 0;
const FAULT_STREAM: u8 = 1;
const FAULT_BUDGET: u8 = 2;
const FAULT_DEAF: u8 = 3;
const FAULT_RESET: u8 = 4;

/// Rounds before the fault that `fault` names.
const ROUNDS_BEFORE: u32 = 10;
/// Rounds from one line to the next.
const ROUNDS_A_LINE: u32 = 10;
/// How long a request that came to nothing may be a lost device's, which is
/// announced after it.
const DOUBT_MS: u64 = 1000;
/// How long nothing more is taken before a flood has reached its end.
const QUIET_MS: u64 = 500;
/// The questions of one helping of the flood.
const QUESTIONS: usize = 64;

const ERROR: u8 = 1;
const INFO: u8 = 3;

/// One diagnostic line, built from parts.
struct Line {
    buf: [u8; 128],
    n: usize,
}

impl Line {
    fn new() -> Self {
        let mut line = Line {
            buf: [0; 128],
            n: 0,
        };
        line.put(b"[gpu_neighbour] ");
        line
    }

    fn put(&mut self, bytes: &[u8]) -> &mut Self {
        for &b in bytes {
            if let Some(to) = self.buf.get_mut(self.n) {
                *to = b;
                self.n += 1;
            }
        }
        self
    }

    fn dec(&mut self, n: u32) -> &mut Self {
        let mut digits = [0u8; 10];
        // SAFETY: ten bytes hold any u32.
        let len = unsafe { fmt_u32_raw(digits.as_mut_ptr(), n) };
        self.put(digits.get(..len).unwrap_or_default())
    }

    fn reason(&mut self, reason: u16) -> &mut Self {
        self.put(gw::reason_name(reason).as_bytes())
    }

    fn log(&self, sys: &SyscallTable, level: u8) {
        // SAFETY: `n` bytes of `buf` are written, and `n` stays within it.
        unsafe { dev_log(sys, level, self.buf.as_ptr(), self.n) };
    }
}

/// The client's tables, and the requests on their way to the provider.
struct Link {
    resources: [ClientResource; RESOURCES],
    pending: [Pending; PENDING],
    next_corr: u64,
    features: u32,
    outbox: [u8; OUTBOX],
    queued: usize,
}

impl Link {
    /// Queue a request that `write` puts together. `false` when there is no
    /// room for it, or the client cannot make it.
    fn ask(&mut self, write: impl FnOnce(&mut GpuClient<'_>, &mut [u8]) -> Option<usize>) -> bool {
        let Some(room) = self.outbox.get_mut(self.queued..) else {
            return false;
        };
        let mut client = GpuClient::new(&mut self.resources, &mut [], &mut self.pending);
        client.next_corr = self.next_corr;
        let made = write(&mut client, room);
        self.next_corr = client.next_corr;
        self.queued += made.unwrap_or(0);
        made.is_some()
    }

    /// Give the client an outcome, and send what follows from it alone: the
    /// view of a new resource, and a fence given back.
    fn hear<'o>(&mut self, outcome: &Outcome<'o>) -> ClientEvent<'o> {
        let room = self.outbox.get_mut(self.queued..).unwrap_or_default();
        let mut client = GpuClient::new(&mut self.resources, &mut [], &mut self.pending);
        client.next_corr = self.next_corr;
        let (event, made) = client.apply(outcome, room);
        self.next_corr = client.next_corr;
        if matches!(event, ClientEvent::Capabilities) {
            self.features = client.features;
        }
        self.queued += made;
        if let Outcome::Completed { fence, .. }
        | Outcome::Failed { fence, .. }
        | Outcome::Cancelled { fence, .. } = *outcome
        {
            if fence != gw::HANDLE_NONE {
                self.ask(|client, out| client.release_fence(out, fence));
            }
        }
        event
    }

    /// The view of the resource `name`, once it has one.
    fn view(&self, name: u32) -> Option<u64> {
        let mut named = self.resources.iter().filter(|r| r.name == name);
        named.find(|r| r.usable()).map(|r| r.view)
    }

    /// Whether there is room for whatever an outcome is answered with.
    fn can_answer(&self) -> bool {
        self.outbox.len() - self.queued >= ANSWER
    }

    /// Send what the channel takes: how many bytes that was.
    fn flush(&mut self, sys: &SyscallTable, commands: i32) -> usize {
        let mut sent = 0;
        while let Some(bytes) = self.outbox.get(sent..self.queued) {
            if bytes.is_empty() {
                break;
            }
            // SAFETY: `sys` is the kernel's table, `commands` this module's
            // output.
            let n = unsafe { dev_channel_write_part(sys, commands, bytes) };
            if n <= 0 {
                break;
            }
            sent += n as usize;
        }
        if sent != 0 {
            self.outbox.copy_within(sent..self.queued, 0);
            self.queued -= sent;
        }
        sent
    }
}

/// What the module is at.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Phase {
    /// The provider's facts are asked for, or will be when it has a device.
    Asking,
    /// The resources are.
    Building,
    /// A picture of the surface's size is, in place of the one before.
    Sizing,
    /// Between two rounds, or after the last.
    Resting,
    /// The tile goes up, over the picture, and back.
    Copying,
    /// The picture is at the display.
    Showing,
    /// Fault 2: two buffers are asked for.
    Begging,
    /// Fault 1: what is no record is on its way.
    Breaking,
    /// Fault 3: requests go out as long as any is taken.
    Flooding,
    /// Fault 4: the reset is asked for.
    Resetting,
    /// Nothing more is sent or read.
    Over,
}

/// What is known of the surface the picture is for.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Sight {
    /// It has not said whether it is seen.
    Untold,
    Hidden,
    Seen,
    /// None is wired: the module draws whether or not anyone looks.
    Unwired,
}

impl Sight {
    /// Whether rounds begin.
    const fn draws(self) -> bool {
        matches!(self, Sight::Seen | Sight::Unwired)
    }
}

struct Neighbour {
    link: Link,
    phase: Phase,
    /// Whether the phase's requests are made: of `Asking` and `Building`.
    asked: bool,
    /// Outcomes the phase still waits for: of `Copying` and `Showing`.
    left: u8,
    /// A device was set up before.
    ready: bool,

    /// The picture's size, and the one the next is to have.
    width: u32,
    height: u32,
    wanted: (u32, u32),
    sight: Sight,
    /// A round is to begin without a pause: the surface is newly seen or has
    /// another size, or the device is new.
    owed: bool,
    pause: u64,
    /// The provider's memory, by its facts.
    budget: u64,
    /// The display's configuration, by its last answer.
    generation: u32,

    /// Rounds that are over, and pictures the display has shown: all, and
    /// those that came to it by a copy on the GPU.
    round: u32,
    shown: u32,
    copied: u32,
    /// The round nothing more is done after; 0 for none.
    rounds: u32,
    /// When the next round begins.
    next: u64,

    /// The fault to commit, and the round it waits for.
    fault: u8,
    due: u32,
    /// What fault 2 was refused with.
    refusals: [u16; 2],
    refused: usize,
    /// When something was last taken of the flood.
    taken: u64,

    /// A request came to nothing: when, and why.
    doubted: bool,
    doubt: u64,
    doubt_reason: u16,

    /// Bytes of the tile that came back, and whether each was right.
    back: usize,
    wrong: bool,

    items_len: usize,
    items: [u8; ITEMS],
    tile: [u8; TILE_BYTES],
}

impl Neighbour {
    fn fail(&mut self, sys: &SyscallTable, why: &[u8]) {
        Line::new().put(b"FAIL ").put(why).log(sys, ERROR);
        self.phase = Phase::Over;
    }

    /// Whether outcomes are read: not once the module is deaf or done, and
    /// not while there is no room for an answer.
    fn hears(&self) -> bool {
        self.phase != Phase::Flooding && self.phase != Phase::Over && self.link.can_answer()
    }

    /// The rounds so far, and what the display made of them.
    fn tally(&self, sys: &SyscallTable, word: &[u8]) {
        let mut line = Line::new();
        line.put(word).dec(self.round).put(b" rounds, shown ");
        line.dec(self.shown).put(b", ").dec(self.copied);
        line.put(b" by a copy on the GPU").log(sys, INFO);
    }

    // ── What comes in ───────────────────────────────────────────────────

    /// The surface is as `traits` states it.
    fn look(&mut self, sys: &SyscallTable, traits: &st::Traits) {
        let sight = if traits.visibility == st::VIS_HIDDEN {
            Sight::Hidden
        } else {
            Sight::Seen
        };
        if sight != self.sight {
            self.sight = sight;
            if sight == Sight::Seen {
                Line::new().put(b"seen").log(sys, INFO);
                self.owed = true;
            } else {
                self.tally(sys, b"hidden: ");
            }
        }
        if let (Some(width), Some(height)) = (
            side(traits.viewport_w_px, traits.dpr_eighths),
            side(traits.viewport_h_px, traits.dpr_eighths),
        ) {
            self.owed |= self.wanted != (width, height);
            self.wanted = (width, height);
        }
    }

    fn hear(&mut self, sys: &SyscallTable, now: u64, outcome: &Outcome<'_>) {
        match *outcome {
            Outcome::Caps { caps, .. } => {
                self.budget = le::u64_at(caps, gw::CAPS_MAX_RESIDENT_BYTES).unwrap_or(0);
            }
            // No request has the number 0: this is said of the stream.
            Outcome::Rejected {
                corr: 0, reason, ..
            } => {
                if self.phase == Phase::Breaking {
                    self.phase = Phase::Over;
                    let mut line = Line::new();
                    line.put(b"fault 1: the stream is over, ").reason(reason);
                    line.log(sys, INFO);
                } else {
                    self.fail(sys, b"its provider cannot read its stream");
                }
                return;
            }
            _ => {}
        }
        match self.link.hear(outcome) {
            ClientEvent::Capabilities if self.phase == Phase::Asking => {
                self.phase = Phase::Building;
                self.asked = false;
            }
            ClientEvent::Finished { tag: FOR_ROUND } if self.phase == Phase::Copying => {
                self.left = self.left.saturating_sub(1);
            }
            ClientEvent::Finished { tag: FOR_SHOW } if self.phase == Phase::Showing => {
                self.left = self.left.saturating_sub(1);
            }
            ClientEvent::Bytes { offset, bytes, .. } if self.phase == Phase::Copying => {
                let from = usize::try_from(offset).unwrap_or(usize::MAX);
                let sent = self.tile.get(from..from.saturating_add(bytes.len()));
                self.wrong |= sent != Some(bytes);
                self.back += bytes.len();
            }
            ClientEvent::SurfaceRetired { surface, outcome } if self.phase == Phase::Showing => {
                self.left = self.left.saturating_sub(1);
                self.link.ask(|client, out| {
                    let corr = client.reserve_upload(FOR_NOTHING)?;
                    gw::req_handle_op(out, corr, gw::OP_RELEASE_SURFACE, surface)
                });
                self.generation = outcome.sink_generation;
                if outcome.disposition == vs::DISPOSITION_PRESENTED {
                    self.shown = self.shown.wrapping_add(1);
                    if outcome.transfer == vs::TRANSFER_DEVICE_COPY {
                        self.copied = self.copied.wrapping_add(1);
                    }
                } else if outcome.disposition == vs::DISPOSITION_REFUSED {
                    self.fail(sys, b"its display cannot show its picture");
                }
            }
            ClientEvent::ResourceReady { name } if name == BEYOND || name == WHOLE => {
                self.fail(sys, b"its provider gave more memory than it has");
            }
            ClientEvent::Failed {
                tag: SPARE_USAGE,
                reason,
            } if self.phase == Phase::Begging => {
                if let Some(to) = self.refusals.get_mut(self.refused) {
                    *to = reason;
                    self.refused += 1;
                }
            }
            // Without a device a provider refuses all it is asked, and says
            // so when it has one: nothing to do until then.
            ClientEvent::Failed { reason, .. } if self.phase != Phase::Asking => {
                if !self.doubted {
                    self.doubted = true;
                    self.doubt = now;
                    self.doubt_reason = reason;
                }
            }
            ClientEvent::DeviceLost => self.lose(sys),
            _ => {}
        }
    }

    /// Every handle is void: begin again with the provider's facts.
    fn lose(&mut self, sys: &SyscallTable) {
        // The end of the device is no news for a stream that has ended.
        if self.phase == Phase::Breaking {
            return;
        }
        if self.phase == Phase::Resetting {
            Line::new()
                .put(b"fault 4: its device was reset")
                .log(sys, INFO);
        } else if self.phase != Phase::Asking && self.phase != Phase::Building {
            Line::new().put(b"lost").log(sys, INFO);
        }
        self.phase = Phase::Asking;
        self.asked = false;
        self.doubted = false;
    }

    // ── What goes out ───────────────────────────────────────────────────

    /// Do what is next where nothing is waited for. Whether anything was.
    fn advance(&mut self, sys: &SyscallTable, now: u64) -> bool {
        if self.phase == Phase::Over {
            return false;
        }
        if self.doubted {
            if now.wrapping_sub(self.doubt) >= DOUBT_MS {
                let mut line = Line::new();
                line.put(b"FAIL a request came to nothing: ");
                line.reason(self.doubt_reason).log(sys, ERROR);
                self.phase = Phase::Over;
            }
            return false;
        }
        match self.phase {
            Phase::Asking if !self.asked => {
                self.asked = self.link.ask(|client, out| client.ask_capabilities(out));
                self.asked
            }
            Phase::Building if !self.asked => {
                self.asked = self.build();
                if !self.asked {
                    self.fail(sys, b"it could not ask for its resources");
                }
                true
            }
            Phase::Building | Phase::Sizing => self.built(sys, now),
            // Everything before has gone, so what follows has room.
            Phase::Resting if self.link.queued == 0 => {
                if self.fault != FAULT_NONE && self.round >= self.due {
                    self.go_wrong(sys, now);
                    return true;
                }
                if !self.sight.draws() || !(self.owed || (now >= self.next && !self.done())) {
                    return false;
                }
                if self.wanted == (self.width, self.height) {
                    self.begin(sys);
                } else {
                    self.resize(sys);
                }
                true
            }
            Phase::Copying if self.left == 0 => {
                self.check(sys, now);
                true
            }
            Phase::Showing if self.left == 0 => {
                self.end(sys, now);
                true
            }
            Phase::Begging if self.refused == self.refusals.len() => {
                self.refused_all(sys);
                true
            }
            Phase::Flooding if self.link.queued == 0 => self.flood(),
            Phase::Flooding if now.wrapping_sub(self.taken) >= QUIET_MS => {
                self.phase = Phase::Over;
                Line::new()
                    .put(b"fault 3: nothing more is taken")
                    .log(sys, INFO);
                false
            }
            _ => false,
        }
    }

    /// Whether every round of `rounds` is over.
    fn done(&self) -> bool {
        self.rounds != 0 && self.round >= self.rounds
    }

    /// The picture's texture, which has the size wanted from here on.
    fn picture(&mut self) -> gw::TextureDesc {
        (self.width, self.height) = self.wanted;
        gw::TextureDesc {
            width: self.width,
            height: self.height,
            usage: gw::USAGE_COPY_DST | gw::USAGE_COPY_SRC,
            rights: gw::RIGHT_ALL,
            ..gw::TextureDesc::default()
        }
    }

    fn build(&mut self) -> bool {
        let bytes = TILE_BYTES as u64;
        let up = gw::USAGE_COPY_DST | gw::USAGE_COPY_SRC;
        let down = gw::USAGE_COPY_DST | gw::USAGE_MAP_READ;
        let picture = self.picture();
        let link = &mut self.link;
        link.ask(|client, out| client.create_buffer(out, UP, bytes, up, gw::RIGHT_ALL))
            && link.ask(|client, out| client.create_buffer(out, DOWN, bytes, down, gw::RIGHT_ALL))
            && link.ask(|client, out| client.create_texture_desc(out, PICTURE, &picture))
    }

    /// Ask for a picture of the size wanted, in place of the one there is: the
    /// display has given that back.
    fn resize(&mut self, sys: &SyscallTable) {
        let picture = self.picture();
        self.phase = Phase::Sizing;
        let link = &mut self.link;
        let made = link.ask(|client, out| client.destroy(out, PICTURE))
            && link.ask(|client, out| client.create_texture_desc(out, PICTURE, &picture));
        if !made {
            self.fail(sys, b"it could not ask for a picture of another size");
        }
    }

    /// Go on to the rounds once every resource is there.
    fn built(&mut self, sys: &SyscallTable, now: u64) -> bool {
        let (Some(up), Some(down), Some(picture)) = (
            self.link.view(UP),
            self.link.view(DOWN),
            self.link.view(PICTURE),
        ) else {
            return false;
        };
        if self.link.features & gw::FEATURE_MIXED_SUBMIT == 0 {
            // A round's last copy reads what those before it wrote.
            self.fail(sys, b"its provider has no general queue");
            return true;
        }
        if !self.lay_out(up, down, picture) {
            self.fail(sys, b"the copies of a round have no room");
            return true;
        }
        if self.phase == Phase::Sizing {
            let mut line = Line::new();
            line.put(b"size ").dec(self.width);
            line.put(b"x").dec(self.height).log(sys, INFO);
        } else {
            let word: &[u8] = if self.ready { b"back" } else { b"ready" };
            Line::new().put(word).log(sys, INFO);
        }
        self.ready = true;
        self.phase = Phase::Resting;
        self.next = now;
        self.owed = true;
        true
    }

    /// The copies of every round: the tile over the whole picture, cut at its
    /// right and lower edges, and the picture's first tile into a buffer.
    fn lay_out(&mut self, up: u64, down: u64, picture: u64) -> bool {
        let rows = |view| gw::BufferCopy {
            view,
            offset: 0,
            bytes_per_row: TILE_ROW,
            rows_per_image: TILE,
        };
        let at = |x, y| gw::TextureCopy {
            view: picture,
            x,
            y,
            aspect: gw::ASPECT_COLOUR,
            ..gw::TextureCopy::default()
        };
        let part = |width, height| gw::CopyExtent {
            width,
            height,
            depth_or_layers: 1,
        };
        self.items_len = 0;
        let mut y = 0;
        while y < self.height {
            let mut x = 0;
            while x < self.width {
                let cut = part(TILE.min(self.width - x), TILE.min(self.height - y));
                let fits =
                    self.item(|out| gw::item_copy_buffer_texture(out, &rows(up), &at(x, y), &cut));
                if !fits {
                    return false;
                }
                x += TILE;
            }
            y += TILE;
        }
        self.item(|out| {
            gw::item_copy_texture_buffer(out, &at(0, 0), &rows(down), &part(TILE, TILE))
        })
    }

    fn item(&mut self, write: impl FnOnce(&mut [u8]) -> Option<usize>) -> bool {
        let made = self.items.get_mut(self.items_len..).and_then(write);
        self.items_len += made.unwrap_or(0);
        made.is_some()
    }

    /// Begin a round: the tile up, the copies, and the tile back.
    fn begin(&mut self, sys: &SyscallTable) {
        draw_tile(&mut self.tile, self.round);
        self.owed = false;
        self.back = 0;
        self.wrong = false;
        self.left = 3;
        self.phase = Phase::Copying;
        let items = self.items.get(..self.items_len).unwrap_or_default();
        let (link, tile) = (&mut self.link, &self.tile);
        let made = link.ask(|client, out| client.upload(out, UP, 0, tile, FOR_ROUND))
            && link
                .ask(|client, out| client.submit_on(out, gw::QUEUE_GENERAL, &[], items, FOR_ROUND))
            && link.ask(|client, out| client.readback(out, DOWN, 0, TILE_BYTES as u32, FOR_ROUND));
        if !made {
            self.fail(sys, b"it could not ask for a round");
        }
    }

    /// The tile is back: compare it, and show the picture where there is a
    /// display for it.
    fn check(&mut self, sys: &SyscallTable, now: u64) {
        if self.back != TILE_BYTES {
            self.fail(sys, b"the tile did not come back whole");
            return;
        }
        if self.wrong {
            self.fail(sys, b"the tile came back with other bytes");
            return;
        }
        if self.link.features & gw::FEATURE_PRESENT_HANDOFF == 0 {
            self.end(sys, now);
            return;
        }
        let Some(view) = self.link.view(PICTURE) else {
            self.fail(sys, b"it has no picture to show");
            return;
        };
        let format = gw::FORMAT_RGBA8_UNORM;
        let export = gw::SurfaceExport {
            sink_generation: self.generation,
            ..gw::SurfaceExport::whole(view, self.width, self.height, format)
        };
        // The export's own completion, and what became of it.
        self.left = 2;
        self.phase = Phase::Showing;
        let made = self.link.ask(|client, out| {
            let corr = client.reserve_upload(FOR_SHOW)?;
            gw::req_export_surface(out, corr, &export)
        });
        if !made {
            self.fail(sys, b"it could not show its picture");
        }
    }

    fn end(&mut self, sys: &SyscallTable, now: u64) {
        self.round = self.round.wrapping_add(1);
        if self.round.is_multiple_of(ROUNDS_A_LINE) {
            let mut line = Line::new();
            line.put(b"round ").dec(self.round);
            line.put(b", shown ").dec(self.shown).log(sys, INFO);
        }
        if self.done() {
            self.tally(sys, b"over: ");
            if self.sight == Sight::Unwired {
                self.phase = Phase::Over;
                return;
            }
        }
        self.next = now.wrapping_add(self.pause);
        self.phase = Phase::Resting;
    }

    // ── What goes wrong ─────────────────────────────────────────────────

    fn go_wrong(&mut self, sys: &SyscallTable, now: u64) {
        let fault = core::mem::replace(&mut self.fault, FAULT_NONE);
        let made = match fault {
            FAULT_STREAM => {
                self.phase = Phase::Breaking;
                self.link.ask(|_, out| {
                    let junk = out.get_mut(..64)?;
                    junk.fill(0xFF);
                    Some(junk.len())
                })
            }
            FAULT_BUDGET => {
                self.phase = Phase::Begging;
                self.refused = 0;
                let (whole, usage) = (self.budget, SPARE_USAGE);
                let beyond = whole.saturating_add(4);
                let link = &mut self.link;
                link.ask(|client, out| {
                    client.create_buffer(out, BEYOND, beyond, usage, gw::RIGHT_ALL)
                }) && link.ask(|client, out| {
                    client.create_buffer(out, WHOLE, whole, usage, gw::RIGHT_ALL)
                })
            }
            FAULT_DEAF => {
                self.phase = Phase::Flooding;
                self.taken = now;
                true
            }
            FAULT_RESET => {
                self.phase = Phase::Resetting;
                self.link.ask(|client, out| {
                    let corr = client.reserve_upload(FOR_RESET)?;
                    gw::req_reset(out, corr, 0)
                })
            }
            _ => {
                let mut line = Line::new();
                line.put(b"FAIL there is no fault ").dec(u32::from(fault));
                line.log(sys, ERROR);
                self.phase = Phase::Over;
                return;
            }
        };
        if !made {
            self.fail(sys, b"it could not go wrong as it was told to");
        }
    }

    /// Both buffers of fault 2 were refused: say with what, and go on.
    fn refused_all(&mut self, sys: &SyscallTable) {
        let [beyond, whole] = self.refusals;
        let short =
            |reason| reason == gw::REASON_OVERSIZE || reason == gw::REASON_RESOURCE_EXHAUSTED;
        if !short(beyond) || !short(whole) {
            self.fail(sys, b"it was refused, but not for want of memory");
            return;
        }
        let mut line = Line::new();
        line.put(b"fault 2: refused, ").reason(beyond);
        line.put(b" then ").reason(whole).log(sys, INFO);
        self.phase = Phase::Resting;
    }

    /// One helping of requests whose answers nobody reads: a tile, which has
    /// to be kept until it is written, and questions with long answers. The
    /// client is not told of them, as it will hear of none.
    fn flood(&mut self) -> bool {
        let Some(view) = self.link.view(UP) else {
            return false;
        };
        let (link, tile) = (&mut self.link, &self.tile);
        let mut asked = link.ask(|client, out| gw::req_upload(out, client.corr(), view, 0, tile));
        for _ in 0..QUESTIONS {
            asked &= link.ask(|client, out| gw::req_query_caps(out, client.corr()));
        }
        asked
    }

    /// Milliseconds until time alone brings something to do.
    fn waits(&self, now: u64) -> Option<u64> {
        let until = |from: u64, ms: u64| ms.saturating_sub(now.wrapping_sub(from));
        if self.phase == Phase::Over {
            None
        } else if self.doubted {
            Some(until(self.doubt, DOUBT_MS))
        } else if self.phase == Phase::Flooding {
            Some(until(self.taken, QUIET_MS))
        } else if self.phase == Phase::Resting && self.sight.draws() && !self.done() {
            Some(self.next.saturating_sub(now))
        } else {
            None
        }
    }
}

/// A side of the picture on a surface with `px` logical pixels along it, at
/// `eighths` of a surface pixel each. `None` for a surface without extent.
fn side(px: u16, eighths: u8) -> Option<u32> {
    let eighths = match eighths {
        st::DPR_UNREPORTED => st::DPR_1X,
        stated => stated,
    };
    let side = u32::from(px) * u32::from(eighths) / 8;
    let least = side.max(u32::from(SIDE_LEAST));
    (px != 0).then_some(least.min(u32::from(SIDE_MOST)))
}

/// The tile of round `round`: the picture's texels, as the module's header
/// states them.
fn draw_tile(tile: &mut [u8; TILE_BYTES], round: u32) {
    for (at, texel) in (0u32..).zip(tile.chunks_exact_mut(4)) {
        let x = (at % TILE).wrapping_add(round) % TILE;
        let y = at / TILE;
        let red = if (x + y) % TILE < TILE / 2 { 224 } else { 32 };
        let bytes = [red, (4 * x) as u8, round as u8, 255];
        for (to, b) in texel.iter_mut().zip(bytes) {
            *to = b;
        }
    }
}

#[repr(C)]
pub struct State {
    syscalls: *const SyscallTable,
    outcomes: i32,
    faults: i32,
    traits: i32,
    commands: i32,
    width: u16,
    height: u16,
    round_ms: u16,
    rounds: u16,
    fault: u8,
    held: usize,
    inbound: [u8; INBOUND],
    it: Neighbour,
}

mod params_def {
    use super::*;

    fluxor_rt::define_params! {
        State;

        1, fault, u8, 0, enum { none = 0, stream = 1, budget = 2, deaf = 3, reset = 4 }
            => |s, d, len| { s.fault = p_u8(d, len, 0, FAULT_NONE); };

        2, width, u16, SIDE, range SIDE_LEAST..=SIDE_MOST
            => |s, d, len| { s.width = p_u16(d, len, 0, SIDE); };

        3, height, u16, SIDE, range SIDE_LEAST..=SIDE_MOST
            => |s, d, len| { s.height = p_u16(d, len, 0, SIDE); };

        4, round_ms, u16, ROUND_MS, range 1..=1000
            => |s, d, len| { s.round_ms = p_u16(d, len, 0, ROUND_MS); };

        5, rounds, u16, 0
            => |s, d, len| { s.rounds = p_u16(d, len, 0, 0); };
    }
}

fluxor_rt::module_facts! { state: State }

/// # Safety
/// Kernel module-ABI entry point: `state` is the loader-owned instance block
/// of `state_size` bytes, `syscalls` the kernel's syscall table, and `params`
/// the config TLV blob of `params_len` bytes (may be null when it is empty).
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if syscalls.is_null() || state.is_null() {
        return abi::answer::INVALID;
    }
    if state_size < core::mem::size_of::<State>() {
        return abi::answer::NO_MEMORY;
    }
    core::ptr::write_bytes(state, 0, core::mem::size_of::<State>());
    let s = &mut *(state as *mut State);
    s.syscalls = syscalls as *const SyscallTable;
    let sys = &*s.syscalls;
    if params.is_null() || params_len == 0 {
        params_def::set_defaults(s);
    } else {
        params_def::parse_tlv(s, params, params_len);
    }
    s.outcomes = in_chan;
    s.commands = out_chan;
    s.faults = dev_channel_port(sys, 0, 1);
    s.traits = dev_channel_port(sys, 0, 2);
    if s.outcomes < 0 || s.commands < 0 {
        let m = b"[gpu_neighbour] refusing to construct: `outcomes` and `commands` must be wired";
        dev_log(sys, ERROR, m.as_ptr(), m.len());
        return abi::answer::INVALID;
    }
    // Zeroed is the value of every field but these: `Phase::Asking` is 0.
    s.it.link.resources = [ClientResource::EMPTY; RESOURCES];
    s.it.link.pending = [Pending::EMPTY; PENDING];
    s.it.link.next_corr = 1;
    s.it.wanted = (u32::from(s.width), u32::from(s.height));
    s.it.sight = if s.traits < 0 {
        Sight::Unwired
    } else {
        Sight::Untold
    };
    s.it.pause = u64::from(s.round_ms);
    s.it.rounds = u32::from(s.rounds);
    s.it.fault = s.fault;
    s.it.due = ROUNDS_BEFORE;
    0
}

/// Read what `outcomes` holds and act on each whole record. Whether anything
/// moved.
unsafe fn listen(s: &mut State, sys: &SyscallTable, now: u64) -> bool {
    let mut moved = false;
    while s.it.hears() {
        if let Some(room) = s.inbound.get_mut(s.held..).filter(|r| !r.is_empty()) {
            let n = (sys.channel_read)(s.outcomes, room.as_mut_ptr(), room.len());
            if n > 0 {
                s.held += n as usize;
                moved = true;
            }
        }
        let mut used = 0;
        while s.it.hears() {
            let Some(rest) = s.inbound.get(used..s.held) else {
                break;
            };
            match gw::decode_outcome(rest) {
                Ok(Some((outcome, n))) => {
                    s.it.hear(sys, now, &outcome);
                    used += n;
                }
                Ok(None) => break,
                Err(_) => {
                    s.it.fail(sys, b"an outcome did not decode");
                    return true;
                }
            }
        }
        if used == 0 {
            break;
        }
        moved = true;
        s.inbound.copy_within(used..s.held, 0);
        s.held -= used;
    }
    moved
}

/// Take the next fault from `faults`, once the last one is committed.
unsafe fn take_fault(s: &mut State, sys: &SyscallTable) {
    if s.faults < 0 || s.it.fault != FAULT_NONE || s.it.phase == Phase::Over {
        return;
    }
    let mut fault = [FAULT_NONE; 1];
    if (sys.channel_read)(s.faults, fault.as_mut_ptr(), fault.len()) == 1 {
        let [next] = fault;
        s.it.fault = next;
        s.it.due = s.it.round;
    }
}

/// Take what `traits` holds, record by record: a surface that was hidden and
/// is seen again has lost its picture, however soon that was.
unsafe fn watch(s: &mut State, sys: &SyscallTable) {
    if s.traits < 0 || s.it.phase == Phase::Over {
        return;
    }
    let mut record = [0u8; st::EVENT_SIZE];
    while (sys.channel_read)(s.traits, record.as_mut_ptr(), record.len()) == record.len() as i32 {
        if let Some(traits) = st::decode(&record) {
            s.it.look(sys, &traits);
        }
    }
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut State);
    let sys = &*s.syscalls;
    let now = dev_millis(sys);
    loop {
        let sent = s.it.link.flush(sys, s.commands) != 0;
        if sent {
            s.it.taken = now;
        }
        let heard = listen(s, sys, now);
        take_fault(s, sys);
        watch(s, sys);
        if !(s.it.advance(sys, now) || sent || heard) {
            break;
        }
    }
    if let Some(ms) = s.it.waits(now) {
        // At most a second: no wait is longer.
        dev_wake_in(sys, (ms.max(1) * 1000) as u32);
    }
    StepReturn::Continue
}

fluxor_rt::wasm_entry!();
