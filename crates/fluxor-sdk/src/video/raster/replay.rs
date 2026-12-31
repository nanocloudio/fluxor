//! Drawing a retained frame: the records from FRAME through COMMIT, walked
//! once per band.

use super::paint::{Opens, Painter, Unplaced};
use super::source::{Resources, Surfaces};
use super::target::{row_range, Target};
use fluxor_abi::contracts::video_draw::{
    parse_for, PRect, Parse, Record, Rect, KIND_BAND, LAYER_FILTER, OP_FILTER,
};
use fluxor_abi::contracts::video_placement::{Layer, LAYERS_MAX};

/// The part of `a` inside `b`; `None` when they do not meet.
pub fn intersect(a: PRect, b: PRect) -> Option<PRect> {
    let x0 = a.x.max(b.x);
    let y0 = a.y.max(b.y);
    let x1 = (u32::from(a.x) + u32::from(a.w)).min(u32::from(b.x) + u32::from(b.w));
    let y1 = (u32::from(a.y) + u32::from(a.h)).min(u32::from(b.y) + u32::from(b.h));
    if u32::from(x0) >= x1 || u32::from(y0) >= y1 {
        return None;
    }
    Some(PRect {
        x: x0,
        y: y0,
        w: (x1 - u32::from(x0)) as u16,
        h: (y1 - u32::from(y0)) as u16,
    })
}

/// One record of an indexed frame: where it is, the rows it can paint, and
/// how many of the records after it belong to it.
///
/// A drawing record's rows are those it paints. A SAVE's are the rows of
/// everything up to its RESTORE, a filter group's whole region among them,
/// and `skip` counts the records through that RESTORE, so a band the level
/// does not reach passes over all of it: the state after the RESTORE is the
/// state before the SAVE. A BAND's are its own rows and `skip` counts the
/// records up to the next BAND. Any other record is visited whenever the walk
/// reaches it.
#[derive(Clone, Copy)]
pub struct Entry {
    at_lo: u16,
    at_hi: u16,
    first: u16,
    end: u16,
    skip: u16,
}

impl Entry {
    /// An empty slot, to build the table an `Index` borrows.
    pub const EMPTY: Entry = Entry {
        at_lo: 0,
        at_hi: 0,
        first: 0,
        end: 0,
        skip: 0,
    };

    fn at(&self) -> usize {
        usize::from(self.at_lo) | usize::from(self.at_hi) << 16
    }
}

/// Rows `first..end` as an entry holds them: clamped to what a `u16` row
/// number reaches, and `(0, 0)` when empty.
fn row_pair(first: i32, end: i32) -> (u16, u16) {
    let first = first.max(0);
    let end = end.min(i32::from(u16::MAX));
    if first >= end {
        (0, 0)
    } else {
        (first as u16, end as u16)
    }
}

/// SAVE groups an index follows at once; a SAVE nested deeper is a record
/// like any other, visited whenever the walk reaches it.
const OPEN_GROUPS: usize = 16;

/// The rows of a retained frame's records, built once when the frame is
/// presented, so that drawing a band visits the records that reach it
/// instead of every record.
///
/// The index covers the records that fit its table, from FRAME on; a frame
/// with more records is walked record by record from where the index
/// ends. An index over no entries makes every band walk the whole frame.
pub struct Index<'m> {
    entries: &'m mut [Entry],
    len: usize,
    /// The frame offset the index ends at: the first record it does not
    /// hold.
    covered: usize,
    /// The region the frame's first drawing record paints whole and
    /// opaque.
    backdrop: Option<PRect>,
}

impl<'m> Index<'m> {
    /// An index over `entries`, holding nothing yet.
    pub fn new(entries: &'m mut [Entry]) -> Self {
        Index {
            entries,
            len: 0,
            covered: 0,
            backdrop: None,
        }
    }

    /// The region every pixel of which the frame's first operation paints
    /// with one opaque colour: its damage, when the frame is unbanded and
    /// begins with an opaque FILL_RECT over all of it. A band inside this
    /// region needs no clearing before `replay`: nothing it held shows.
    /// `None` for any other frame, and for a frame the index does not
    /// hold.
    pub fn backdrop(&self) -> Option<PRect> {
        self.backdrop
    }

    /// Records the index holds.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Forget the frame.
    pub fn clear(&mut self) {
        self.len = 0;
        self.covered = 0;
        self.backdrop = None;
    }

    /// Index `frame` (one frame's records, FRAME first), drawn with
    /// `resources`. One walk over the records.
    pub fn build<R: Resources, const OPS: u64>(
        &mut self,
        frame: &[u8],
        painter: &mut Painter<'_, OPS>,
        resources: &R,
    ) {
        self.clear();
        let cap = self.entries.len().min(usize::from(u16::MAX));
        let mut open = [0u16; OPEN_GROUPS];
        let mut depth = 0usize;
        // SAVEs the painter or `open` has no room for.
        let mut loose = 0usize;
        let mut band: Option<usize> = None;
        let mut damage = None;
        let mut at = 0usize;
        while let Some(rest) = frame.get(at..) {
            let Parse::Record { record, consumed } = parse_for::<OPS>(rest, usize::MAX) else {
                break;
            };
            if matches!(record, Record::Commit { .. }) || self.len >= cap {
                break;
            }
            let i = self.len;
            // The rows of the record itself; `None` for one visited
            // whenever the walk reaches it.
            let mut rows: Option<(u16, u16)> = None;
            match record {
                Record::Frame { damage: d, .. } => {
                    damage = Some(d);
                    painter.begin(d);
                    depth = 0;
                    loose = 0;
                    band = None;
                }
                Record::Band { y, rows: h } => {
                    // The state resets: every group still open ends here.
                    self.close(&open[..depth], band.take(), i);
                    depth = 0;
                    loose = 0;
                    let part = damage.and_then(|d| {
                        intersect(
                            d,
                            PRect {
                                x: d.x,
                                y,
                                w: d.w,
                                h,
                            },
                        )
                    });
                    painter.begin(part.unwrap_or(PRect {
                        x: 0,
                        y: 0,
                        w: 0,
                        h: 0,
                    }));
                    rows = Some(match part {
                        Some(p) => row_pair(i32::from(p.y), i32::from(p.y) + i32::from(p.h)),
                        None => (0, 0),
                    });
                    band = Some(i);
                }
                Record::Save => {
                    let before = painter.saved();
                    painter.state(&record);
                    if painter.saved() > before && depth < OPEN_GROUPS {
                        open[depth] = i as u16;
                        depth += 1;
                        rows = Some((0, 0));
                    } else {
                        loose += 1;
                    }
                }
                Record::Restore => {
                    painter.state(&record);
                    if loose > 0 {
                        loose -= 1;
                    } else if depth > 0 {
                        depth -= 1;
                        let g = usize::from(open[depth]);
                        if let Some(e) = self.entries.get_mut(g) {
                            e.skip = (i - g) as u16;
                        }
                    }
                }
                _ => {
                    let own = if painter.state(&record) {
                        // A filter can paint all of its group's region,
                        // whatever is drawn in it.
                        match record {
                            Record::LayerBegin {
                                kind: LAYER_FILTER, ..
                            } if OPS & OP_FILTER != 0 => painter.group_rows(),
                            _ => (0, 0),
                        }
                    } else {
                        // The record straight after FRAME.
                        if i == 1 {
                            self.backdrop = damage.filter(|d| painter.cover(&record, *d).is_some());
                        }
                        let (first, end) = painter.rows_of(&record, resources).unwrap_or((0, 0));
                        // Inside a filter group a record reaches every band
                        // within the program's reach of its rows.
                        let reach = i32::try_from(painter.filter_reach()).unwrap_or(i32::MAX);
                        let own = if first < end {
                            row_pair(first.saturating_sub(reach), end.saturating_add(reach))
                        } else {
                            (0, 0)
                        };
                        rows = Some(own);
                        own
                    };
                    // Every open level reaches what this record does.
                    if own.0 < own.1 {
                        for g in open.iter().take(depth) {
                            if let Some(e) = self.entries.get_mut(usize::from(*g)) {
                                if e.first >= e.end {
                                    (e.first, e.end) = own;
                                } else {
                                    e.first = e.first.min(own.0);
                                    e.end = e.end.max(own.1);
                                }
                            }
                        }
                    }
                }
            }
            let (first, end) = rows.unwrap_or((0, u16::MAX));
            let Some(slot) = self.entries.get_mut(i) else {
                break;
            };
            *slot = Entry {
                at_lo: at as u16,
                at_hi: (at >> 16) as u16,
                first,
                end,
                skip: 0,
            };
            self.len = i + 1;
            at += consumed;
        }
        // A group the index ends inside is visited whenever it is reached:
        // the records after the index are walked one by one, in its state.
        for g in open.iter().take(depth) {
            if let Some(e) = self.entries.get_mut(usize::from(*g)) {
                e.first = 0;
                e.end = u16::MAX;
                e.skip = 0;
            }
        }
        self.close(&[], band, self.len);
        self.covered = at;
    }

    /// End the groups in `open` and the band begun at entry `band`, at
    /// entry `end`: an unreached one passes over every entry before `end`.
    fn close(&mut self, open: &[u16], band: Option<usize>, end: usize) {
        for g in open.iter().map(|g| usize::from(*g)).chain(band) {
            if let Some(e) = self.entries.get_mut(g) {
                e.skip = (end - 1).saturating_sub(g) as u16;
            }
        }
    }
}

/// What the walk of a frame carries from record to record.
struct Walk {
    region: PRect,
    damage: Option<PRect>,
    drawing: bool,
}

impl Walk {
    /// Take one record: whether the walk goes on.
    fn take<R: Resources, S: Surfaces, T: Target<OPS>, const OPS: u64>(
        &mut self,
        record: &Record<'_>,
        painter: &mut Painter<'_, OPS>,
        target: &mut T,
        resources: &R,
        surfaces: &S,
    ) -> bool {
        match *record {
            Record::Frame { damage: d, .. } => {
                self.damage = Some(d);
                self.drawing = begin(painter, d, self.region);
            }
            Record::Band { y, rows } => {
                self.drawing = match self.damage {
                    Some(d) => {
                        let rows = PRect {
                            x: d.x,
                            y,
                            w: d.w,
                            h: rows,
                        };
                        intersect(d, rows).is_some_and(|part| begin(painter, part, self.region))
                    }
                    None => false,
                };
            }
            Record::Commit { .. } => return false,
            _ if self.drawing => painter.apply(target, record, resources, surfaces),
            _ => {}
        }
        true
    }
}

/// A frame's records and the index over the first of them.
struct Records<'a> {
    frame: &'a [u8],
    entries: &'a [Entry],
}

/// Where a walk of a frame is: at an entry of the index, or past them all at a
/// byte of the frame.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Cursor {
    entry: usize,
    at: usize,
}

/// What a walk comes to.
enum Step<'a> {
    Record(Record<'a>),
    /// A BAND none of whose rows are asked for: nothing is drawn until the
    /// next one.
    Passed,
}

impl<'a> Records<'a> {
    /// The next record that may reach rows `b0..b1`; `None` at the end of the
    /// frame, or at a record that does not parse.
    fn next<const OPS: u64>(&self, c: &mut Cursor, (b0, b1): (i32, i32)) -> Option<Step<'a>> {
        while let Some(e) = self.entries.get(c.entry) {
            c.entry += 1;
            if i32::from(e.end) <= b0 || i32::from(e.first) >= b1 {
                c.entry += usize::from(e.skip);
                if self.frame.get(e.at()) == Some(&KIND_BAND) {
                    return Some(Step::Passed);
                }
                continue;
            }
            return match parse_for::<OPS>(self.frame.get(e.at()..)?, usize::MAX) {
                Parse::Record { record, .. } => Some(Step::Record(record)),
                _ => None,
            };
        }
        match parse_for::<OPS>(self.frame.get(c.at..)?, usize::MAX) {
            Parse::Record { record, consumed } => {
                c.at += consumed;
                Some(Step::Record(record))
            }
            _ => None,
        }
    }
}

/// Draw the part of `frame` that falls in `target`'s region.
///
/// `frame` is one frame's records, FRAME first, and `index` the index
/// built over it. The target is drawn over as it stands: a consumer that
/// retains no pixels clears it first. Rows of any height give the same
/// pixels as the whole frame drawn at once, and the index changes no
/// pixel: it only names the records a band need not visit. In a banded
/// frame only the BANDs that reach the target's rows are drawn, each from
/// the state its BAND record resets to.
///
/// On a target that asks for it (`Target::PARTS`), a plain group is drawn in
/// place where the target takes it (`Painter::group_in_place`); any other, and
/// all that is drawn under a clip path, is drawn a part after another.
///
/// The walk stops at COMMIT, at the end of `frame`, or at a record that
/// does not parse.
pub fn replay<R: Resources, S: Surfaces, T: Target<OPS>, const OPS: u64>(
    frame: &[u8],
    index: &Index<'_>,
    painter: &mut Painter<'_, OPS>,
    target: &mut T,
    resources: &R,
    surfaces: &S,
) {
    let region = target.region();
    let mut walk = Walk {
        region,
        damage: None,
        drawing: false,
    };
    let records = Records {
        frame,
        entries: index.entries.get(..index.len).unwrap_or(&[]),
    };
    let mut c = Cursor {
        entry: 0,
        at: index.covered,
    };
    loop {
        let from = c;
        // A group in place draws in its own box: `parts` looks for the records
        // of what begins there in these rows too.
        let rows = row_range(if T::PARTS { target.region() } else { region });
        let record = match records.next::<OPS>(&mut c, rows) {
            Some(Step::Record(record)) => record,
            Some(Step::Passed) => {
                walk.drawing = false;
                continue;
            }
            None => return,
        };
        if T::PARTS && walk.drawing {
            if painter.group_in_place(target, &record) {
                continue;
            }
            if let Some(opens) = painter.opens(&record, resources) {
                c = parts(&records, from, opens, painter, target, resources, surfaces);
                continue;
            }
        }
        if !walk.take(&record, painter, target, resources, surfaces) {
            return;
        }
    }
}

/// Draw what the record at `from` begins, a part at a time, each from the
/// state it begins in: where the walk goes on. The state is then as the
/// record found it, which is what a group leaves; what a clip path's level
/// leaves, its RESTORE undoes, or the LAYER_END of the group in place it is in.
fn parts<R: Resources, S: Surfaces, T: Target<OPS>, const OPS: u64>(
    records: &Records<'_>,
    from: Cursor,
    opens: Opens,
    painter: &mut Painter<'_, OPS>,
    target: &mut T,
    resources: &R,
    surfaces: &S,
) -> Cursor {
    let region = target.region();
    let kept = painter.keep();
    let level = painter.saved();
    // Where it ends, the box it draws in, and how far its filters reach.
    let mut end = from;
    let mut all = None;
    let mut reach = 0;
    loop {
        let mut next = end;
        let Some(Step::Record(record)) = records.next::<OPS>(&mut next, row_range(region)) else {
            break;
        };
        let past = match record {
            Record::Frame { .. } | Record::Band { .. } | Record::Commit { .. } => true,
            Record::Restore | Record::LayerEnd => painter.saved() == level,
            _ => false,
        };
        if past {
            break;
        }
        end = next;
        if !painter.inside() {
            // A mask's group, and then the one that shows through it.
            all = painter.opened(&record, resources).or(all);
        }
        painter.state(&record);
        reach = painter.filter_reach().max(reach);
        let whole = match opens {
            Opens::Record => true,
            Opens::Group => matches!(record, Record::LayerEnd) && painter.settled(),
            Opens::Level => false,
        };
        if whole {
            break;
        }
    }
    painter.back(kept);
    let Some((all, cut)) = all.and_then(|all| Some((all, painter.within(&all, region)?))) else {
        return end;
    };
    let (columns, rows) = painter.part((all.hi - all.lo, all.end - all.first), reach);
    // Parts lie where they would with nothing cut away.
    let first = |of: i32, from: i32, each: i32| of - (of - from).checked_rem(each).unwrap_or(0);
    let mut y = first(cut.first, all.first, rows);
    while y < cut.end {
        let mut x = first(cut.lo, all.lo, columns);
        while x < cut.hi {
            let (x0, y0) = (x.max(cut.lo), y.max(cut.first));
            let part = PRect {
                x: x0 as u16,
                y: y0 as u16,
                w: ((x + columns).min(cut.hi) - x0) as u16,
                h: ((y + rows).min(cut.end) - y0) as u16,
            };
            painter.keep();
            target.narrow(Some((part, [all.lo, all.first])));
            let mut c = from;
            // What has no row in the part is passed over, and so may the end
            // be: a record past it is none of these.
            while let Some(Step::Record(record)) = records.next::<OPS>(&mut c, row_range(part)) {
                if c > end {
                    break;
                }
                painter.apply(target, &record, resources, surfaces);
                if c == end {
                    break;
                }
            }
            painter.back(kept);
            x += columns;
        }
        y += rows;
    }
    target.narrow(None);
    end
}

/// Reset `painter` to `clip`; whether anything of it lies in `region`.
fn begin<const OPS: u64>(painter: &mut Painter<'_, OPS>, clip: PRect, region: PRect) -> bool {
    painter.begin(clip);
    intersect(clip, region).is_some()
}

/// Walk `frame` once for its SURFACE records: `f` is called at each with
/// the painter in the state it is drawn in, and the record's input, filter,
/// `src` and `dst`. A record is placed inside the frame's damage, and a BAND's
/// inside its rows; or, with `within`, inside that alone.
fn each_surface<const OPS: u64, F>(
    frame: &[u8],
    painter: &mut Painter<'_, OPS>,
    within: Option<PRect>,
    mut f: F,
) where
    F: FnMut(&Painter<'_, OPS>, u8, u8, &PRect, &Rect),
{
    const NONE: PRect = PRect {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    };
    let mut damage = None;
    let mut at = 0usize;
    while let Some(rest) = frame.get(at..) {
        let Parse::Record { record, consumed } = parse_for::<OPS>(rest, usize::MAX) else {
            break;
        };
        at += consumed;
        match record {
            Record::Frame { damage: d, .. } => {
                damage = Some(d);
                painter.begin(within.unwrap_or(d));
            }
            Record::Band { y, rows } => {
                if let Some(d) = damage {
                    let rows = PRect {
                        x: d.x,
                        y,
                        w: d.w,
                        h: rows,
                    };
                    painter.begin(within.unwrap_or(intersect(d, rows).unwrap_or(NONE)));
                }
            }
            Record::Commit { .. } => break,
            Record::Surface {
                input,
                filter,
                src,
                dst,
            } => f(painter, input, filter, &src, &dst),
            _ => {
                painter.state(&record);
            }
        }
    }
}

/// The pixels of `frame` that SURFACE records naming an input in `inputs`
/// (bit `i` for input `i`) can paint: the box around every such record's
/// destination, inside its clip rectangle and the `width × height`
/// surface, and in a filter group as far around that as the program
/// reaches. `None` when no record names one, or none reaches the surface.
/// This is what a consumer repaints when one of those inputs commits a
/// frame.
pub fn surface_reach<const OPS: u64>(
    frame: &[u8],
    painter: &mut Painter<'_, OPS>,
    inputs: u32,
    width: u16,
    height: u16,
) -> Option<PRect> {
    let mut found: Option<(u32, u32, u32, u32)> = None;
    each_surface(frame, painter, None, |painter, input, _, _, dst| {
        if input >= 32 || inputs & (1 << input) == 0 || dst.w <= 0 || dst.h <= 0 {
            return;
        }
        let shape = painter.placed(dst);
        if shape.is_empty() {
            return;
        }
        let (c0, c1) = shape.columns();
        let (r0, r1) = shape.rows();
        let reach = i32::try_from(painter.filter_reach()).unwrap_or(i32::MAX);
        let low = |v: i32| v.saturating_sub(reach).max(0) as u32;
        let high = |v: i32, end: u16| (v.saturating_add(reach).max(0) as u32).min(u32::from(end));
        let (x0, y0) = (low(c0), low(r0));
        let (x1, y1) = (high(c1, width), high(r1, height));
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        found = Some(match found {
            Some((a, b, c, d)) => (a.min(x0), b.min(y0), c.max(x1), d.max(y1)),
            None => (x0, y0, x1, y1),
        });
    });
    let (x0, y0, x1, y1) = found?;
    Some(PRect {
        x: x0 as u16,
        y: y0 as u16,
        w: (x1 - x0) as u16,
        h: (y1 - y0) as u16,
    })
}

/// The layers of a frame whose SURFACE records a display shows itself
/// (`Surfaces::placed`), bottom to top, as `video_placement` sends them.
#[derive(Clone, Copy)]
pub struct Layers {
    layers: [Layer; LAYERS_MAX],
    len: usize,
    /// The inputs a SURFACE named where no layer can stand for it: inside a
    /// group, or under a rotation, a skew or a mirroring. Bit `i` for input
    /// `i`. Such a record leaves no hole and no layer.
    pub unplaced: u32,
}

impl Layers {
    /// No layer.
    pub const NONE: Layers = Layers {
        layers: [Layer::NONE; LAYERS_MAX],
        len: 0,
        unplaced: 0,
    };

    /// The layers, bottom to top.
    pub fn as_slice(&self) -> &[Layer] {
        self.layers.get(..self.len).unwrap_or(&[])
    }

    /// Put `layer` on top; an input already on a layer moves to it, since a
    /// display shows each input once.
    fn put(&mut self, layer: Layer) {
        let mut kept = 0usize;
        for i in 0..self.len {
            let Some(held) = self.layers.get(i).copied() else {
                break;
            };
            if held.input != layer.input {
                if let Some(slot) = self.layers.get_mut(kept) {
                    *slot = held;
                }
                kept += 1;
            }
        }
        if let Some(slot) = self.layers.get_mut(kept) {
            *slot = layer;
            kept += 1;
        }
        self.len = kept;
    }
}

/// The layers `frame` is shown over, on a `width × height` picture: all of
/// them, whatever part of the picture the frame repaints.
pub fn layers<const OPS: u64>(
    frame: &[u8],
    painter: &mut Painter<'_, OPS>,
    width: u16,
    height: u16,
) -> Layers {
    let mut found = Layers::NONE;
    let picture = PRect {
        x: 0,
        y: 0,
        w: width,
        h: height,
    };
    each_surface(
        frame,
        painter,
        Some(picture),
        |painter, input, filter, src, dst| {
            if usize::from(input) >= LAYERS_MAX {
                return;
            }
            match painter.layer(input, filter, src, dst, (width, height)) {
                Ok(Some(layer)) => found.put(layer),
                Ok(None) => {}
                Err(Unplaced) => found.unplaced |= 1 << input,
            }
        },
    );
    found
}
