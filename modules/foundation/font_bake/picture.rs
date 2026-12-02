//! Baking colour outlines into a glyph pack of format `picture`: the
//! `pict` section (a `picture_pack` of every colour glyph's layers over
//! shared paths) and the `cglf` section (which glyph draws which entry).
//!
//! A path's coordinates are font units of 64 fx, y down, so a consumer
//! draws a glyph at `p` ppem with the matrix entry `(p << 16) /
//! units_per_em` (`video_draw` COLOUR GLYPHS). A layer drawn without a
//! transform shares one path per outline glyph; a transformed one has a
//! path of its own.

use fluxor_abi::contracts::picture_pack as pp;
use fluxor_abi::contracts::video_draw::{path as vpath, Rect, PATH_COORD_MAX};

use super::bake::{BakeError, Out, Refused};
use super::closure::GlyphSet;
use super::colr::{self, Colr, Layer, Paint};
use super::raster::floor;
use super::ttf::{Font, Point, Sink, Transform};

/// Why a colour glyph is left out (the module's `REFUSALS`).
pub const R_GRADIENT: u8 = 0;
pub const R_COMPOSITE: u8 = 1;
pub const R_CURRENT_ALPHA: u8 = 2;
pub const R_PAINT: u8 = 3;
pub const R_PATH: u8 = 4;

fn refusal(r: colr::Refuse) -> u8 {
    match r {
        colr::Refuse::Gradient => R_GRADIENT,
        colr::Refuse::Composite => R_COMPOSITE,
        colr::Refuse::CurrentAlpha => R_CURRENT_ALPHA,
        colr::Refuse::Paint => R_PAINT,
    }
}

/// `map` bits: the index, plus one, of the path an outline glyph drawn
/// without a transform has; whether a glyph draws in colour; whether a pass
/// has met the outline glyph.
const INDEX: u32 = (1 << 30) - 1;
const COLOUR: u32 = 1 << 30;
const SEEN: u32 = 1 << 31;

/// An outline in font units, through a transform, as a `video_draw` path:
/// counted, and written to `out` when there is one.
struct PathSink<'o, 'b> {
    out: Option<&'o mut Out<'b>>,
    m: Transform,
    commands: u32,
    edges: u32,
    open: bool,
    box_: [i32; 4],
    any: bool,
    bad: bool,
    last: (f32, f32),
}

impl<'o, 'b> PathSink<'o, 'b> {
    fn new(out: Option<&'o mut Out<'b>>, m: &Transform) -> Self {
        PathSink {
            out,
            m: *m,
            commands: 0,
            edges: 0,
            open: false,
            box_: [0; 4],
            any: false,
            bad: false,
            last: (0.0, 0.0),
        }
    }

    /// A point in fx: x right, y down.
    fn fx(&mut self, x: f32, y: f32) -> (i32, i32) {
        let (tx, ty) = self.m.apply(x, y);
        let round = |v: f32| -> Option<i32> {
            let r = floor(v * 64.0 + 0.5);
            (r.abs() <= PATH_COORD_MAX as f32).then_some(r as i32)
        };
        match (round(tx), round(-ty)) {
            (Some(a), Some(b)) => {
                if !self.any {
                    self.box_ = [a, b, a, b];
                    self.any = true;
                }
                self.box_ = [
                    self.box_[0].min(a),
                    self.box_[1].min(b),
                    self.box_[2].max(a),
                    self.box_[3].max(b),
                ];
                (a, b)
            }
            _ => {
                self.bad = true;
                (0, 0)
            }
        }
    }

    fn command(&mut self, verb: u8, points: &[(f32, f32)]) {
        self.commands += 1;
        self.edges = self.edges.saturating_add(vpath::edges_of(verb));
        let mut fx = [(0i32, 0i32); 3];
        for (i, &(x, y)) in points.iter().enumerate() {
            fx[i] = self.fx(x, y);
        }
        if let Some(out) = self.out.as_deref_mut() {
            out.u8(verb);
            for &(x, y) in &fx[..points.len()] {
                out.u32(x as u32);
                out.u32(y as u32);
            }
        }
    }

    /// A drawing command with no subpath open starts one where the last
    /// command ended.
    fn start(&mut self) {
        if !self.open {
            let (x, y) = self.last;
            self.command(vpath::MOVE, &[(x, y)]);
            self.open = true;
        }
    }

    fn within_limits(&self) -> bool {
        !self.bad
            && self.commands <= fluxor_abi::contracts::video_draw::PATH_COMMANDS_MAX
            && self.edges <= fluxor_abi::contracts::video_draw::PATH_EDGES_MAX
    }
}

impl Sink for PathSink<'_, '_> {
    fn move_to(&mut self, x: f32, y: f32) {
        self.command(vpath::MOVE, &[(x, y)]);
        self.open = true;
        self.last = (x, y);
    }
    fn line_to(&mut self, x: f32, y: f32) {
        self.start();
        self.command(vpath::LINE, &[(x, y)]);
        self.last = (x, y);
    }
    fn quad_to(&mut self, cx: f32, cy: f32, x: f32, y: f32) {
        self.start();
        self.command(vpath::QUAD, &[(cx, cy), (x, y)]);
        self.last = (x, y);
    }
    fn cubic_to(&mut self, c1x: f32, c1y: f32, c2x: f32, c2y: f32, x: f32, y: f32) {
        self.start();
        self.command(vpath::CUBIC, &[(c1x, c1y), (c2x, c2y), (x, y)]);
        self.last = (x, y);
    }
    fn close(&mut self) {
        if self.open {
            self.command(vpath::CLOSE, &[]);
            self.open = false;
        }
    }
}

fn is_identity(m: &Transform) -> bool {
    m.xx == 1.0 && m.xy == 0.0 && m.yx == 0.0 && m.yy == 1.0 && m.dx == 0.0 && m.dy == 0.0
}

/// Run `f` over the layers of every colour glyph `map` marks, in glyph
/// order, with the path index each layer draws, assigning indices as
/// paths are first met: a pass that writes paths and one that writes
/// entries meet them in the same order. `SEEN` is clear before and after.
fn each_layer(
    colr: &Colr,
    glyphs: u16,
    map: &mut [u32],
    mut f: impl FnMut(u16, &Layer, u32, bool),
) -> u32 {
    let mut next = 0u32;
    for g in 0..glyphs {
        if map[usize::from(g)] & COLOUR == 0 {
            continue;
        }
        let _ = colr.walk(g, &mut |layer: &Layer| {
            let (index, new) = if is_identity(&layer.m) {
                let slot = &mut map[usize::from(layer.glyph)];
                if *slot & SEEN != 0 {
                    ((*slot & INDEX) - 1, false)
                } else {
                    *slot = (*slot & !INDEX) | SEEN | (next + 1);
                    next += 1;
                    (next - 1, true)
                }
            } else {
                next += 1;
                (next - 1, true)
            };
            f(g, layer, index, new);
        });
    }
    for v in map[..usize::from(glyphs)].iter_mut() {
        *v &= !SEEN;
    }
    next
}

/// Write the `pict` section: the picture pack of every glyph in `set` the
/// font draws in colour; glyphs refused are listed in `refused`. The
/// glyphs drawn are marked `COLOUR` in `map`, a word per glyph.
pub fn write_pictures(
    font: &Font,
    colr: &Colr,
    set: &GlyphSet,
    points: &mut [Point],
    map: &mut [u32],
    refused: &mut Refused,
    out: &mut Out,
) -> Result<(), BakeError> {
    let glyphs = font.glyphs;
    let map = &mut map[..usize::from(glyphs)];
    map.fill(0);
    // Which glyphs draw in colour: every layer read, and its outline a
    // path the contract takes.
    let mut entries = 0u32;
    for g in 0..glyphs {
        if !set.has(g) || !colr.has(g) {
            continue;
        }
        let mut fits = true;
        let mut layers = 0u32;
        let walked = colr.walk(g, &mut |layer: &Layer| {
            let mut sink = PathSink::new(None, &layer.m);
            if font.outline(layer.glyph, points, &mut sink).is_err() {
                sink.bad = true;
            }
            sink.close();
            fits &= sink.within_limits();
            layers += 1;
        });
        match walked {
            Err(r) => refused.push(g, refusal(r)),
            Ok(()) if !fits || layers > u32::from(u16::MAX) => refused.push(g, R_PATH),
            // A colour drawing of no layers draws nothing: the glyph is
            // left out of `cglf`, as one without a drawing is.
            Ok(()) if layers == 0 => {}
            Ok(()) => {
                map[usize::from(g)] |= COLOUR;
                entries += 1;
            }
        }
    }

    let pict = out.len;
    out.bytes(&pp::MAGIC);
    out.u8(0);
    out.u8(0);
    out.u16(2);
    out.u32(entries);
    out.u32(0);
    let dir = out.reserve(2 * pp::DIR_ENTRY);

    // The path section: its table, then each path as it is first met.
    let paths_at = out.len;
    let count = each_layer(colr, glyphs, map, |_, _, _, _| {});
    out.u32(count);
    let table = out.reserve(count as usize * 4);
    let mut failed = false;
    each_layer(colr, glyphs, map, |_, layer, index, new| {
        if !new || failed {
            return;
        }
        out.put_u32(table + index as usize * 4, (out.len - paths_at) as u32);
        let header = out.reserve(vpath::HEADER);
        let mut sink = PathSink::new(Some(out), &layer.m);
        failed |= font.outline(layer.glyph, points, &mut sink).is_err();
        sink.close();
        let (commands, edges, b) = (sink.commands, sink.edges, sink.box_);
        for (i, v) in b.iter().enumerate() {
            out.put_u32(header + 4 * i, *v as u32);
        }
        out.put_u32(header + vpath::OFF_COMMANDS, commands);
        out.put_u32(header + vpath::OFF_EDGES, edges);
    });
    if out.full {
        return Err(BakeError::Room);
    }
    let paths_len = out.len - paths_at;
    out.align4();

    // The entries: each glyph's view box, the bounds of its layers' paths,
    // and its layers.
    let ents_at = out.len;
    out.u32(entries);
    let offsets = out.reserve(entries as usize * 4);
    let mut current: Option<u16> = None;
    let mut k = 0usize;
    let mut entry_at = 0usize;
    let mut layers = 0u16;
    let mut boxes = [0i32; 4];
    let mut any = false;
    let finish = |out: &mut Out, at: usize, layers: u16, b: [i32; 4], any: bool| {
        let [x0, y0, x1, y1] = if any { b } else { [0; 4] };
        let vb = Rect {
            x: x0,
            y: y0,
            w: (x1 - x0).max(1),
            h: (y1 - y0).max(1),
        };
        for (i, v) in [vb.x, vb.y, vb.w, vb.h].into_iter().enumerate() {
            out.put_u32(at + pp::ENTRY_VIEW_BOX + 4 * i, v as u32);
        }
        out.put_u16(at + pp::ENTRY_LAYERS, layers);
    };
    each_layer(colr, glyphs, map, |g, layer, index, _| {
        if current != Some(g) {
            if current.is_some() {
                finish(out, entry_at, layers, boxes, any);
            }
            current = Some(g);
            out.put_u32(offsets + k * 4, (out.len - ents_at) as u32);
            k += 1;
            entry_at = out.reserve(pp::ENTRY_HEADER);
            layers = 0;
            any = false;
        }
        let path_box = out
            .buf
            .get(paths_at..paths_at + paths_len)
            .and_then(|s| vpath::Path::read(vpath::pack_entry(s, index + 1)?))
            .map(|p| p.header);
        if let Some(h) = path_box.filter(|h| h.commands > 0) {
            let b = [h.x0, h.y0, h.x1, h.y1];
            boxes = if any {
                [
                    boxes[0].min(b[0]),
                    boxes[1].min(b[1]),
                    boxes[2].max(b[2]),
                    boxes[3].max(b[3]),
                ]
            } else {
                b
            };
            any = true;
        }
        let at = out.reserve(pp::LAYER);
        out.put_u32(at + pp::LAYER_PATH, index);
        match layer.paint {
            Paint::Solid(c) => {
                if let Some(d) = out
                    .buf
                    .get_mut(at + pp::LAYER_COLOUR..at + pp::LAYER_COLOUR + 4)
                {
                    d.copy_from_slice(&c);
                }
            }
            Paint::Current => {
                if let Some(d) = out.buf.get_mut(at + pp::LAYER_PAINT) {
                    *d = pp::PAINT_CURRENT;
                }
            }
        }
        layers = layers.saturating_add(1);
    });
    if current.is_some() {
        finish(out, entry_at, layers, boxes, any);
    }
    let ents_len = out.len - ents_at;
    if out.full {
        return Err(BakeError::Room);
    }
    if failed || k as u32 != entries {
        return Err(BakeError::Picture);
    }
    for (i, (tag, at, len)) in [
        (pp::TAG_ENTRIES, ents_at, ents_len),
        (pp::TAG_PATHS, paths_at, paths_len),
    ]
    .into_iter()
    .enumerate()
    {
        out.put_u32(dir + i * pp::DIR_ENTRY, tag);
        out.put_u32(dir + i * pp::DIR_ENTRY + 4, (at - pict) as u32);
        out.put_u32(dir + i * pp::DIR_ENTRY + 8, len as u32);
    }
    pp::Pack::parse(&out.buf[pict..out.len]).map_err(|_| BakeError::Picture)?;
    Ok(())
}

/// Write the `cglf` section: the colour glyphs `write_pictures` marked, in
/// glyph order, each drawing the entry of its position.
pub fn write_colour_glyphs(glyphs: u16, map: &[u32], out: &mut Out) {
    let marked = |g: u16| map[usize::from(g)] & COLOUR != 0;
    let n = (0..glyphs).filter(|&g| marked(g)).count();
    out.u32(n as u32);
    for g in (0..glyphs).filter(|&g| marked(g)) {
        out.u16(g);
    }
    out.align4();
    for i in 0..n {
        out.u32(i as u32);
    }
}
