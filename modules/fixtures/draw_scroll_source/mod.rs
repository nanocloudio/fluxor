//! draw_scroll_source — a page taller than the screen, scrolled a step a
//! frame, for a rasteriser whose speed is being measured.
//!
//! The stream opens with the page's resources, made up here one at a time in
//! `Scene::bytes`: the pictures of the `pixmaps` scene, or the glyph strike of
//! the `interface` scene. Frames follow, one for each display refresh
//! `refresh` reports or, with that unwired, one every `frame_us`. A page is
//! equal cells in rows (`Page`); a frame holds the cells that show, and what
//! scrolls off the top comes back at the bottom.
//!
//! Records are written whole into `out` and sent as `draw` takes them, so a
//! consumer that is behind holds the page still and loses nothing.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::contracts::glyph_pack::{FORMAT_A8, STRIKE_ENTRY};
use abi::contracts::video_draw::{self as vd, Record};
use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;
use fluxor_sdk::crypto::sha256::sha256;

const WIDTH_DEFAULT: u16 = 1920;
const HEIGHT_DEFAULT: u16 = 1080;
const STEP_DEFAULT: u16 = 256;
const PIXMAPS_DEFAULT: u16 = 1000;
const SIDE_DEFAULT: u8 = 48;
/// The smallest picture whose number still shows in it, and the largest
/// `Scene::bytes` holds.
const SIDE_MIN: u8 = 8;
const SIDE_MAX: u8 = 64;
const FRAME_US_DEFAULT: u32 = 16_667;

/// The values of `scene`.
const PIXMAPS: u8 = 0;
const INTERFACE: u8 = 1;

/// The largest frame, FRAME through COMMIT: the `frame_bytes` fact.
const FRAME_BYTES: u32 = 65_536;
/// FRAME, COMMIT and the FILL_RECT under the cells.
const FRAME_FIXED: u32 =
    (3 * vd::HEADER + vd::FRAME_LEN + vd::COMMIT_LEN + vd::FILL_RECT_LEN) as u32;
/// One picture's record.
const PIXMAP_BYTES: u32 = (vd::HEADER + vd::PIXMAP_LEN) as u32;
/// Bytes of a resource in one RES_DATA record.
const PART: usize = 4096;
/// The records written and not yet sent.
const OUT: usize = 8192;
/// Times `out` is sent from in one step, before the rest is left to the next.
const ROUNDS: usize = 16;
/// The largest resource.
const BYTES: usize = SIDE_MAX as usize * SIDE_MAX as usize * 4;

/// The strike: glyphs of `GLYPH_W × GLYPH_H`, each some of a letter's five
/// strokes. An even number of them, so the entry table follows the ids with
/// no padding.
const GLYPHS: usize = 30;
const GLYPH_W: usize = 8;
const GLYPH_H: usize = 14;
const STRIKE_BYTES: usize = 8 + GLYPHS * 2 + GLYPHS * STRIKE_ENTRY + GLYPHS * GLYPH_W * GLYPH_H;
const _: () = assert!(STRIKE_BYTES <= BYTES && GLYPHS.is_multiple_of(2));
/// From one glyph of a line to the next, pixels; after a word, twice that.
const ADVANCE: i16 = 9;

/// Cards, and their measures in pixels.
const CARDS: u32 = 120;
const CARD_W: i32 = 600;
const CARD_H: i32 = 200;
const CARD_GAP: i32 = 30;
const CARD_RADIUS: i32 = 14;
const CARD_INSET: i32 = 24;
const SHADOW_DROP: i32 = 6;
const SHADOW_SIGMA: i32 = 8;
/// How far past its card a shadow shows: four sigma, and the drop.
const SHADOW_REACH: i32 = 4 * SHADOW_SIGMA + SHADOW_DROP;
const BUTTON_W: i32 = 120;
const BUTTON_H: i32 = 28;
/// The records of a card, in the order they paint.
const SHADOW: u32 = 0;
const BODY: u32 = 1;
const EDGE: u32 = 2;
const TITLE: u32 = 3;
const TEXT: u32 = 4;
const BUTTON: u32 = 7;
const LABEL: u32 = 8;
const CARD_PARTS: u32 = 9;
/// Glyphs in the title, in each line of text and on the button.
const TITLE_RUN: usize = 24;
const TEXT_RUN: usize = 48;
const LABEL_RUN: usize = 10;
/// A card's records.
const CARD_BYTES: u32 = (CARD_PARTS as usize * vd::HEADER
    + vd::SHADOW_RRECT_LEN
    + 2 * vd::FILL_RRECT_LEN
    + vd::BORDER_LEN
    + 5 * vd::GLYPHS_FIXED
    + (TITLE_RUN + 3 * TEXT_RUN + LABEL_RUN) * vd::GLYPH_ENTRY) as u32;

/// What the stream is up to.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Open,
    Define,
    Fill,
    /// The next frame waits for its refresh.
    Wait,
    Ground,
    Cells,
    Commit,
}

/// A page of equal cells in rows, and how far it is scrolled. Lengths are in
/// fx.
#[repr(C)]
#[derive(Clone, Copy)]
struct Page {
    cells: u32,
    /// Cells in a row; not zero.
    across: u32,
    /// Where the first cell is.
    first: [i32; 2],
    /// From one cell to the next, across and down.
    pitch: [i32; 2],
    /// A cell's height, and how far past it what it draws reaches.
    tall: i32,
    reach: i32,
    /// The page's height: at least what lets a cell show once at a time.
    period: i32,
    /// The screen's height.
    height: i32,
    scroll: i32,
    /// The cells leave nothing of the screen uncovered.
    full: bool,
}

/// What of the stream is written, and what comes next.
#[repr(C)]
struct Scene {
    width: u16,
    height: u16,
    step: u16,
    pixmaps: u16,
    kind: u8,
    side: u8,
    phase: Phase,
    page: Page,
    revision: u32,
    /// The resource being defined, of `resources`.
    id: u16,
    resources: u16,
    /// Bytes of it written, of the `len` in `bytes`.
    offset: usize,
    len: usize,
    /// The next record of the cells.
    item: u32,
    bytes: [u8; BYTES],
}

#[repr(C)]
pub struct State {
    syscalls: *const SyscallTable,
    refresh: i32,
    draw: i32,
    frame_us: u32,
    /// A frame is owed for a refresh.
    due: bool,
    /// When the next frame is due while `refresh` is unwired.
    next_us: u64,
    /// The bytes of `out` that hold records, and how many of them are sent.
    len: usize,
    sent: usize,
    out: [u8; OUT],
    scene: Scene,
}

mod params_def {
    use super::*;
    fluxor_rt::define_params! {
        State;
        1, width, u16, WIDTH_DEFAULT
            => |s, d, len| { s.scene.width = p_u16(d, len, 0, WIDTH_DEFAULT); };
        2, height, u16, HEIGHT_DEFAULT
            => |s, d, len| { s.scene.height = p_u16(d, len, 0, HEIGHT_DEFAULT); };
        3, scene, u8, 0, enum { pixmaps = 0, interface = 1 }
            => |s, d, len| { s.scene.kind = p_u8(d, len, 0, PIXMAPS); };
        4, step, u16, STEP_DEFAULT
            => |s, d, len| { s.scene.step = p_u16(d, len, 0, STEP_DEFAULT); };
        5, pixmaps, u16, PIXMAPS_DEFAULT
            => |s, d, len| { s.scene.pixmaps = p_u16(d, len, 0, PIXMAPS_DEFAULT); };
        6, side, u8, SIDE_DEFAULT, range 8..=64
            => |s, d, len| { s.scene.side = p_u8(d, len, 0, SIDE_DEFAULT); };
        7, frame_us, u32, FRAME_US_DEFAULT
            => |s, d, len| { s.frame_us = p_u32(d, len, 0, FRAME_US_DEFAULT); };
    }
}

fluxor_rt::module_facts! { state: State }

/// `pixels` in fx.
const fn fx(pixels: i32) -> i32 {
    pixels * vd::FX_ONE
}

/// A number that looks like chance, from `n`.
fn mix(n: u32) -> u32 {
    let x = n.wrapping_add(1).wrapping_mul(0x9E37_79B1);
    let x = (x ^ (x >> 15)).wrapping_mul(0x85EB_CA77);
    x ^ (x >> 13)
}

/// Write `value` at `at`, when `out` reaches that far.
fn put(out: &mut [u8], at: usize, value: u8) {
    if let Some(byte) = out.get_mut(at) {
        *byte = value;
    }
}

/// Write picture `i`, `side` pixels square, into `out`: its length. It is
/// shaded from corner to corner in a colour of its own, and sixteen squares
/// in the middle say `i` in binary, the ones lighter by more than two
/// colours can differ: so no two pictures are alike.
fn picture(out: &mut [u8], i: u32, side: u32) -> usize {
    let side = side.max(1);
    let pixels = (side * side) as usize;
    let [r, g, b, _] = mix(i).to_le_bytes();
    for (n, pixel) in (0u32..).zip(out.chunks_exact_mut(4).take(pixels)) {
        let (x, y) = (n % side, n / side);
        // Six squares a side, the outer ones the picture's edge.
        let (column, row) = (x * 6 / side, y * 6 / side);
        let inside = (1..5).contains(&column) && (1..5).contains(&row);
        let one = inside && (i >> ((row - 1) * 4 + column - 1)) & 1 == 1;
        let light = 32 + (x + y) * 32 / side + if one { 96 } else { 0 };
        let level = |hue: u8| (light + u32::from(hue & 63)) as u8;
        for (to, from) in pixel.iter_mut().zip([level(r), level(g), level(b), 255]) {
            *to = from;
        }
    }
    pixels * 4
}

/// Write the strike into `out`: its length.
fn strike(out: &mut [u8]) -> usize {
    let entries = 8 + GLYPHS * 2;
    let bitmaps = entries + GLYPHS * STRIKE_ENTRY;
    out.fill(0);
    put(out, 0, GLYPH_H as u8);
    put(out, 4, GLYPHS as u8);
    for g in 0..GLYPHS {
        // Bits of `strokes`: left, right, top, middle, bottom.
        let strokes = g + 1;
        put(out, 8 + g * 2, strokes as u8);
        let entry = entries + g * STRIKE_ENTRY;
        put(out, entry, GLYPH_W as u8);
        put(out, entry + 2, GLYPH_H as u8);
        // The bitmap stands on the baseline.
        put(out, entry + 6, GLYPH_H as u8);
        let from = g * GLYPH_W * GLYPH_H;
        put(out, entry + 8, from as u8);
        put(out, entry + 9, (from >> 8) as u8);
        for y in 0..GLYPH_H {
            for x in 0..GLYPH_W {
                let has = |bit: usize, there: bool| there && (strokes >> bit) & 1 == 1;
                let ink = has(0, x < 2)
                    || has(1, x + 2 >= GLYPH_W)
                    || has(2, y < 2)
                    || has(3, y == 6 || y == 7)
                    || has(4, y + 2 >= GLYPH_H);
                // Every other pixel is part covered, as the edges of small text.
                let cover = if (x + y) % 2 == 0 { 255 } else { 160 };
                put(
                    out,
                    bitmaps + from + y * GLYPH_W + x,
                    if ink { cover } else { 0 },
                );
            }
        }
    }
    STRIKE_BYTES
}

impl Page {
    /// The page of a scene on a `width × height` screen.
    fn of(s: &Scene) -> Page {
        let (width, height) = (i32::from(s.width), i32::from(s.height));
        let side = i32::from(s.side).max(1);
        // Across, in pixels: the first cell, from one to the next, and how
        // many. The last picture of a row may run off the screen.
        let (cells, first, pitch, across, tall, reach) = if s.kind == PIXMAPS {
            let across = width / side + i32::from(width % side != 0);
            (u32::from(s.pixmaps), 0, [side, side], across, side, 0)
        } else {
            let pitch = [CARD_W + CARD_GAP, CARD_H + CARD_GAP];
            let across = (width - CARD_GAP) / pitch[0];
            (CARDS, CARD_GAP, pitch, across, CARD_H, SHADOW_REACH)
        };
        let across = across.max(1) as u32;
        let rows = cells / across + u32::from(cells % across != 0);
        let rows_high = rows as i32 * pitch[1];
        let period = rows_high.max(height + tall + 2 * reach);
        Page {
            cells,
            across,
            first: [fx(first), fx(first)],
            pitch: [fx(pitch[0]), fx(pitch[1])],
            tall: fx(tall),
            reach: fx(reach),
            period: fx(period),
            height: fx(height),
            scroll: 0,
            full: s.kind == PIXMAPS && cells % across == 0 && period == rows_high,
        }
    }

    /// The most cells that show at once.
    fn most(&self) -> u32 {
        let rows = (self.height + self.tall + 2 * self.reach) / self.pitch[1].max(1) + 1;
        (rows as u32).saturating_mul(self.across).min(self.cells)
    }

    /// Where cell `i` is on the screen, or `None` when none of it shows.
    fn place(&self, i: u32) -> Option<[i32; 2]> {
        let across = self.across.max(1);
        let (row, column) = ((i / across) as i32, (i % across) as i32);
        let x = self.first[0] + column * self.pitch[0];
        let mut y = self.first[1] + row * self.pitch[1] - self.scroll;
        if y + self.tall + self.reach <= 0 {
            y += self.period;
        }
        (y - self.reach < self.height).then_some([x, y])
    }
}

impl Scene {
    /// The stream's resources, how many and their bytes together.
    fn size(&self) -> (u16, u32) {
        if self.kind == PIXMAPS {
            let side = u32::from(self.side);
            (self.pixmaps, u32::from(self.pixmaps) * side * side * 4)
        } else {
            (1, STRIKE_BYTES as u32)
        }
    }

    /// The bytes of the largest frame.
    fn most(&self) -> u32 {
        let each = if self.kind == PIXMAPS {
            PIXMAP_BYTES
        } else {
            CARD_BYTES
        };
        FRAME_FIXED.saturating_add(self.page.most().saturating_mul(each))
    }

    /// Write as many whole records as fit `out`: their length, 0 when the
    /// next one waits for a refresh. `due` is one, and is taken.
    fn compose(&mut self, out: &mut [u8], due: &mut bool) -> usize {
        let mut at = 0;
        while let Some(n) = out.get_mut(at..).and_then(|out| self.write_next(out, due)) {
            at += n;
        }
        at
    }

    /// Write the next record at the front of `out`, and move on: its length,
    /// 0 where there is nothing to write, or `None` when it does not fit or
    /// waits for a refresh.
    fn write_next(&mut self, out: &mut [u8], due: &mut bool) -> Option<usize> {
        let (width, height) = (self.width, self.height);
        match self.phase {
            Phase::Open => {
                let (resources, resource_bytes) = self.size();
                let n = vd::write(
                    out,
                    &Record::Stream(vd::Stream {
                        width,
                        height,
                        band_rows: 0,
                        max_depth: 0,
                        max_resources: resources,
                        resource_bytes,
                        generation: 1,
                    }),
                )?;
                self.resources = resources;
                self.phase = Phase::Define;
                Some(n)
            }
            Phase::Define => {
                // Made once: only when its record has room.
                if out.len() < vd::HEADER + vd::RES_DEF_PIXMAP_LEN {
                    return None;
                }
                let n = self.define(out)?;
                self.offset = 0;
                self.phase = Phase::Fill;
                Some(n)
            }
            Phase::Fill => {
                let rest = self.bytes.get(self.offset..self.len)?;
                let part = rest.get(..rest.len().min(PART))?;
                let n = vd::write(
                    out,
                    &Record::ResData {
                        id: self.id,
                        offset: self.offset as u32,
                        bytes: part,
                    },
                )?;
                self.offset += part.len();
                if self.offset == self.len {
                    self.id += 1;
                    self.phase = if self.id < self.resources {
                        Phase::Define
                    } else {
                        Phase::Wait
                    };
                }
                Some(n)
            }
            Phase::Wait => {
                if !*due {
                    return None;
                }
                let n = vd::write(
                    out,
                    &Record::Frame {
                        generation: 1,
                        revision: self.revision,
                        damage: vd::PRect {
                            x: 0,
                            y: 0,
                            w: width,
                            h: height,
                        },
                    },
                )?;
                *due = false;
                self.phase = Phase::Ground;
                Some(n)
            }
            Phase::Ground => {
                let n = if self.page.full {
                    0
                } else {
                    vd::write(
                        out,
                        &Record::FillRect {
                            rect: vd::Rect {
                                x: 0,
                                y: 0,
                                w: fx(i32::from(width)),
                                h: fx(i32::from(height)),
                            },
                            colour: [232, 235, 241, 255],
                            current: false,
                            paint: false,
                        },
                    )?
                };
                self.item = 0;
                self.phase = Phase::Cells;
                Some(n)
            }
            Phase::Cells => {
                let parts = if self.kind == PIXMAPS { 1 } else { CARD_PARTS };
                let (cell, part) = (self.item / parts, self.item % parts);
                if cell >= self.page.cells {
                    self.phase = Phase::Commit;
                    return Some(0);
                }
                let n = match self.page.place(cell) {
                    None => 0,
                    Some(at) if self.kind == PIXMAPS => self.pixmap(out, cell, at)?,
                    Some(at) => card(out, cell, part, at)?,
                };
                self.item += 1;
                Some(n)
            }
            Phase::Commit => {
                let n = vd::write(
                    out,
                    &Record::Commit {
                        revision: self.revision,
                    },
                )?;
                self.revision = self.revision.wrapping_add(1);
                self.page.scroll =
                    (self.page.scroll + i32::from(self.step)) % self.page.period.max(1);
                self.phase = Phase::Wait;
                Some(n)
            }
        }
    }

    /// Make resource `id` in `bytes` and write its definition.
    fn define(&mut self, out: &mut [u8]) -> Option<usize> {
        let (kind, format, side) = if self.kind == PIXMAPS {
            let side = self.side;
            self.len = picture(&mut self.bytes, u32::from(self.id), u32::from(side));
            (vd::RES_PIXMAP, vd::PIXMAP_RGBA8, u16::from(side))
        } else {
            self.len = strike(&mut self.bytes);
            (vd::RES_GLYPH_STRIKE, FORMAT_A8, 0)
        };
        let bytes = self.bytes.get(..self.len)?;
        vd::write(
            out,
            &Record::ResDef(vd::ResDef {
                id: self.id,
                kind,
                format,
                total_len: self.len as u32,
                digest: sha256(bytes),
                width: side,
                height: side,
            }),
        )
    }

    /// Write picture `i` at `at`.
    fn pixmap(&self, out: &mut [u8], i: u32, [x, y]: [i32; 2]) -> Option<usize> {
        let side = u16::from(self.side);
        let whole = i32::from(self.step) % vd::FX_ONE == 0;
        vd::write(
            out,
            &Record::Pixmap {
                id: i as u16,
                filter: if whole {
                    vd::FILTER_NEAREST
                } else {
                    vd::FILTER_BILINEAR
                },
                src: vd::PRect {
                    x: 0,
                    y: 0,
                    w: side,
                    h: side,
                },
                dst: vd::Rect {
                    x,
                    y,
                    w: fx(i32::from(side)),
                    h: fx(i32::from(side)),
                },
            },
        )
    }
}

/// Write record `part` of card `i`, whose corner is at `x`, `y`.
fn card(out: &mut [u8], i: u32, part: u32, [x, y]: [i32; 2]) -> Option<usize> {
    let body = vd::Rect {
        x,
        y,
        w: fx(CARD_W),
        h: fx(CARD_H),
    };
    let radii = |r: i32| vd::Radii([[fx(r); 2]; 4]);
    // The button is on the card's last row, and its label on the button.
    let button = vd::Rect {
        x: x + fx(CARD_INSET),
        y: y + fx(CARD_H - CARD_INSET - BUTTON_H),
        w: fx(BUTTON_W),
        h: fx(BUTTON_H),
    };
    let [r, g, b, _] = mix(i).to_le_bytes();
    let line = |down: i32| [x + fx(CARD_INSET), y + fx(down)];
    let record = match part {
        SHADOW => Record::ShadowRRect {
            rect: vd::Rect {
                y: y + fx(SHADOW_DROP),
                ..body
            },
            radii: radii(CARD_RADIUS),
            sigma: fx(SHADOW_SIGMA),
            spread: 0,
            colour: [20, 30, 60, 70],
            inset: false,
        },
        BODY => Record::FillRRect {
            rect: body,
            radii: radii(CARD_RADIUS),
            colour: [255, 255, 255, 255],
            current: false,
            paint: false,
        },
        EDGE => Record::Border {
            rect: body,
            radii: radii(CARD_RADIUS),
            widths: [vd::FX_ONE; 4],
            colours: [[204, 209, 219, 255]; 4],
            current: false,
            paint: false,
        },
        TITLE => return text::<TITLE_RUN>(out, i, part, [24, 28, 36, 255], line(38)),
        BUTTON => Record::FillRRect {
            rect: button,
            radii: radii(BUTTON_H / 2),
            colour: [r & 127, g & 127, b & 127, 255],
            current: false,
            paint: false,
        },
        LABEL => {
            let at = [button.x + fx(16), button.y + fx(21)];
            return text::<LABEL_RUN>(out, i, part, [255, 255, 255, 255], at);
        }
        _ => {
            let down = 70 + (part - TEXT) as i32 * 24;
            return text::<TEXT_RUN>(out, i, part, [88, 94, 108, 255], line(down));
        }
    };
    vd::write(out, &record)
}

/// Write a line of `N` glyphs, its baseline from `x`, `y`: words made up from
/// the card's number and the line's.
fn text<const N: usize>(
    out: &mut [u8],
    card: u32,
    line: u32,
    colour: vd::Colour,
    [x, y]: [i32; 2],
) -> Option<usize> {
    let mut entries = [[0u8; vd::GLYPH_ENTRY]; N];
    for (k, entry) in (0u32..).zip(entries.iter_mut()) {
        let roll = mix(card << 16 | line << 8 | k);
        let steps = if k == 0 {
            0
        } else if (roll >> 16).is_multiple_of(6) {
            2
        } else {
            1
        };
        let glyph = (roll % GLYPHS as u32) as u16;
        *entry = vd::glyph_entry(glyph, steps * ADVANCE * vd::FX_ONE as i16, 0);
    }
    let run = vd::Glyphs::new(0, colour, x, y, entries.as_flattened())?;
    vd::write(out, &Record::Glyphs(run))
}

/// Whether the display has refreshed since the last call, or `frame_us` is
/// over while nothing says so. The next call is then armed.
unsafe fn refreshed(s: &mut State, sys: &SyscallTable) -> bool {
    if s.refresh >= 0 {
        let mut bytes = [0u8; 16];
        let mut any = false;
        loop {
            let n = (sys.channel_read)(s.refresh, bytes.as_mut_ptr(), bytes.len());
            any |= n > 0;
            if n < bytes.len() as i32 {
                return any;
            }
        }
    }
    let now = dev_micros(sys);
    let period = u64::from(s.frame_us);
    let due = now >= s.next_us;
    if due {
        // A frame's time after the last, or after now when that is past.
        s.next_us = s.next_us.saturating_add(period);
        if s.next_us <= now {
            s.next_us = now.saturating_add(period);
        }
    }
    let left = s.next_us.saturating_sub(now).min(u64::from(s.frame_us));
    dev_wake_in(sys, left as u32);
    due
}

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
    if !params.is_null() && params_len > 0 {
        params_def::parse_tlv(s, params, params_len);
    } else {
        params_def::set_defaults(s);
    }
    s.refresh = in_chan;
    s.draw = out_chan;
    s.scene.phase = Phase::Open;
    s.scene.revision = 1;
    s.scene.page = Page::of(&s.scene);
    let scene = &s.scene;
    let refuse: Option<&[u8]> = if s.draw < 0 {
        Some(b"[draw_scroll_source] refusing to construct: `draw` must be wired")
    } else if scene.width == 0 || scene.height == 0 || scene.pixmaps == 0 || s.frame_us == 0 {
        Some(b"[draw_scroll_source] refusing to construct: width, height, pixmaps and frame_us must be non-zero")
    } else if scene.side < SIDE_MIN || scene.side > SIDE_MAX || scene.kind > INTERFACE {
        Some(b"[draw_scroll_source] refusing to construct: side is 8 to 64, and scene is pixmaps or interface")
    } else if scene.most() > FRAME_BYTES {
        Some(b"[draw_scroll_source] refusing to construct: a frame would be over 65536 bytes: a larger side, or a smaller screen")
    } else {
        None
    };
    if let Some(line) = refuse {
        dev_log(&*s.syscalls, 1, line.as_ptr(), line.len());
        return abi::answer::INVALID;
    }
    0
}

/// # Safety
/// Kernel module-ABI entry point: `state` is the instance block this module's
/// `module_new` initialised, live and exclusively this module's for the call.
#[cfg_attr(not(feature = "host-test"), unsafe(no_mangle))]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut c_void) -> StepReturn {
    let s = &mut *(state as *mut State);
    let sys = &*s.syscalls;
    if refreshed(s, sys) {
        s.due = true;
    }
    for _ in 0..ROUNDS {
        if s.sent == s.len {
            s.sent = 0;
            s.len = s.scene.compose(&mut s.out, &mut s.due);
        }
        let rest = s.out.get(s.sent..s.len).unwrap_or(&[]);
        if rest.is_empty() {
            return StepReturn::Continue;
        }
        let n = dev_channel_write_part(sys, s.draw, rest);
        if n <= 0 {
            return StepReturn::Continue;
        }
        s.sent += n as usize;
    }
    StepReturn::Burst
}

fluxor_rt::wasm_entry!();
