//! Baking outlines into a glyph pack of format `picture`: the `pict`
//! section (a `picture_pack` of every glyph's layers over shared paths)
//! and the `cglf` section (which glyph draws which entry). The layers are
//! a font's colour drawing (`colr.rs`: a `COLR` glyph's fills, clips and
//! groups) or, for a font without `COLR`, each glyph's own outline as one
//! layer painted in the current colour.
//!
//! A path's coordinates are font units of 64 fx, y down, so a consumer
//! draws a glyph at `p` ppem with the matrix entry `(p << 16) /
//! units_per_em` (`video_draw` COLOUR GLYPHS). A layer drawn without a
//! transform shares one path per outline glyph; a transformed one has a
//! path of its own. A gradient fill's paint is a `grad` record (paints
//! 2–4), a source-over composite a group (modes 3, 4), a glyph clipping a
//! paint a clip layer (mode 5), the text colour with an alpha of its own
//! paint 5, and, when the pack holds more than one palette, a palette
//! colour paint 6 over the `pals` section (every `CPAL` palette with its
//! light/dark flags, then the palettes derived at bake time). A glyph past
//! the consumer's limits (`path_commands`, `path_edges`, `gradient_stops`,
//! `layer_depth`, `clip_paths`) is refused and left out of `cglf`.

use fluxor_abi::contracts::picture_pack as pp;
use fluxor_abi::contracts::video_draw::{
    self as vd, path as vpath, Rect, PATH_COMMANDS_MAX, PATH_COORD_MAX, PATH_EDGES_MAX,
};

use super::bake::{BakeError, Out, Refused};
use super::closure::GlyphSet;
use super::colr::{self, Colr, Kind, Layer, Paint};
use super::options::{self, Base, Derived};
use super::raster::{floor, Bold};
use super::ttf::{Font, Point, Sink, Transform, IDENTITY};

/// The consumer's limits a picture glyph is held to: its `path_commands`,
/// `path_edges`, `gradient_stops`, `layer_depth` and `clip_paths` facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub commands: u32,
    pub edges: u32,
    pub stops: u8,
    pub depth: u8,
    pub clips: u8,
}

impl Limits {
    /// The contract's ceilings: every glyph a pack can hold.
    pub const MAX: Limits = Limits {
        commands: PATH_COMMANDS_MAX,
        edges: PATH_EDGES_MAX,
        stops: u8::MAX,
        depth: u8::MAX,
        clips: u8::MAX,
    };
}

/// What draws each glyph: its layers, in order. An enum, not a trait
/// object: a module carries no vtables (no absolute addresses in data).
#[derive(Clone, Copy)]
pub enum Drawing<'a> {
    /// The font's `COLR` layers.
    Colr(&'a Colr<'a>),
    /// The font's plain outlines: every glyph one layer, its own
    /// outline, in the current colour.
    Outlines,
}

impl Drawing<'_> {
    /// Whether `glyph` has a drawing.
    pub fn has(&self, glyph: u16) -> bool {
        match self {
            Drawing::Colr(colr) => colr.has(glyph),
            Drawing::Outlines => true,
        }
    }

    /// `glyph`'s layers, in drawing order; or why it is refused.
    pub fn walk(&self, glyph: u16, f: &mut impl FnMut(&Layer)) -> Result<(), colr::Refuse> {
        match self {
            Drawing::Colr(colr) => colr.walk(glyph, f),
            Drawing::Outlines => {
                f(&Layer::fill(glyph, IDENTITY, Paint::Current));
                Ok(())
            }
        }
    }

    /// A gradient's kind and stops.
    fn gradient_shape(&self, g: &colr::Gradient) -> Result<colr::GradientShape, colr::Refuse> {
        match self {
            Drawing::Colr(colr) => colr.gradient_shape(g),
            Drawing::Outlines => Err(colr::Refuse::Paint),
        }
    }

    /// A gradient's PAINT payload into `p`; whether it names a palette
    /// entry.
    fn write_gradient(&self, g: &colr::Gradient, p: &mut [u8]) -> Result<bool, colr::Refuse> {
        match self {
            Drawing::Colr(colr) => colr.write_gradient(g, p),
            Drawing::Outlines => Err(colr::Refuse::Paint),
        }
    }
}

/// Why a colour glyph is left out (the module's `REFUSALS`; 5 to 7 are
/// `bake.rs`'s).
pub const R_GRADIENT: u8 = 0;
pub const R_COMPOSITE: u8 = 1;
/// The glyph paints the text colour and an `rgba8` bake has no
/// `current_color`.
pub const R_CURRENT: u8 = 2;
pub const R_PAINT: u8 = 3;
pub const R_PATH: u8 = 4;
pub const R_LIMITS: u8 = 8;
pub const R_VARIABLE: u8 = 9;

fn refusal(r: colr::Refuse) -> u8 {
    match r {
        colr::Refuse::Gradient => R_GRADIENT,
        colr::Refuse::Composite => R_COMPOSITE,
        colr::Refuse::Paint => R_PAINT,
        colr::Refuse::Variable => R_VARIABLE,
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
pub struct PathSink<'o, 'b> {
    out: Option<&'o mut Out<'b>>,
    m: Transform,
    pub commands: u32,
    pub edges: u32,
    open: bool,
    /// The box of every point, fx, inclusive.
    pub box_: [i32; 4],
    any: bool,
    /// A point lies past `PATH_COORD_MAX`.
    pub bad: bool,
    last: (f32, f32),
}

impl<'o, 'b> PathSink<'o, 'b> {
    pub fn new(out: Option<&'o mut Out<'b>>, m: &Transform) -> Self {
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

    /// Whether the path is one the consumer draws: every point in range,
    /// and its counts within `limits`.
    fn within_limits(&self, limits: Limits) -> bool {
        !self.bad && self.commands <= limits.commands && self.edges <= limits.edges
    }

    /// Finish the path written to `out`: its header, at `at`, where
    /// `HEADER` bytes were reserved before the commands — its box and its
    /// counts.
    pub fn finish(self, at: usize) {
        let Some(out) = self.out else {
            return;
        };
        for (i, v) in self.box_.iter().enumerate() {
            out.put_u32(at + 4 * i, *v as u32);
        }
        out.put_u32(at + vpath::OFF_COMMANDS, self.commands);
        out.put_u32(at + vpath::OFF_EDGES, self.edges);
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

/// The transforms a layer's outline is drawn through: the path's own and
/// the one it is grown after. Grown, the outline is grown where the path
/// lies (after the layer's transform), so every layer of a glyph grows
/// alike.
fn transforms(bold: &Bold, m: &Transform) -> (Transform, Transform) {
    if bold.on() {
        (IDENTITY, *m)
    } else {
        (*m, IDENTITY)
    }
}

fn is_identity(m: &Transform) -> bool {
    m.xx == 1.0 && m.xy == 0.0 && m.yx == 0.0 && m.yy == 1.0 && m.dx == 0.0 && m.dy == 0.0
}

/// Run `f` over the layers of every glyph `map` marks, in glyph order,
/// with the path index each fill or clip draws, assigning indices as
/// paths are first met: a pass that writes paths and one that writes
/// entries meet them in the same order (a group layer has index 0 and is
/// never new). `SEEN` is clear before and after.
fn each_layer(
    drawing: Drawing<'_>,
    glyphs: u16,
    map: &mut [u32],
    mut f: impl FnMut(u16, &Layer, u32, bool),
) -> u32 {
    let mut next = 0u32;
    for g in 0..glyphs {
        if map[usize::from(g)] & COLOUR == 0 {
            continue;
        }
        let _ = drawing.walk(g, &mut |layer: &Layer| {
            if !layer.has_path() {
                f(g, layer, 0, false);
                return;
            }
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

/// The most groups nested and clips live at once a drawing reaches.
struct Nesting {
    depth: u32,
    max_depth: u32,
    /// Clips live, and those opened at each group level.
    live: u32,
    max_live: u32,
    level: [u32; 64],
}

impl Nesting {
    const NONE: Nesting = Nesting {
        depth: 0,
        max_depth: 0,
        live: 0,
        max_live: 0,
        level: [0; 64],
    };

    fn layer(&mut self, kind: Kind) {
        let at = (self.depth as usize).min(self.level.len() - 1);
        match kind {
            Kind::Fill => {}
            Kind::Clip => {
                self.level[at] += 1;
                self.live += 1;
                self.max_live = self.max_live.max(self.live);
            }
            Kind::GroupBegin => {
                self.depth += 1;
                self.max_depth = self.max_depth.max(self.depth);
                let at = (self.depth as usize).min(self.level.len() - 1);
                self.level[at] = 0;
            }
            Kind::GroupEnd => {
                self.live -= self.level[at].min(self.live);
                self.level[at] = 0;
                self.depth = self.depth.saturating_sub(1);
            }
        }
    }
}

/// Write one layer's 24 bytes at `at`.
fn put_layer(out: &mut Out, at: usize, l: &pp::Layer) {
    if let Some(b) = out.buf.get_mut(at..at + pp::LAYER) {
        b.fill(0);
        b[pp::LAYER_PATH..pp::LAYER_PATH + 4].copy_from_slice(&l.path.to_le_bytes());
        b[pp::LAYER_MODE] = l.mode;
        b[pp::LAYER_PAINT] = l.paint;
        b[pp::LAYER_JOIN] = l.join;
        b[pp::LAYER_CAP] = l.cap;
        b[pp::LAYER_COLOUR..pp::LAYER_COLOUR + 4].copy_from_slice(&l.colour);
        b[pp::LAYER_WIDTH..pp::LAYER_WIDTH + 4].copy_from_slice(&l.width.to_le_bytes());
        b[pp::LAYER_MITER..pp::LAYER_MITER + 2].copy_from_slice(&l.miter_limit.to_le_bytes());
        b[pp::LAYER_DASH..pp::LAYER_DASH + 2].copy_from_slice(&l.dash.to_le_bytes());
        b[pp::LAYER_PAINT_REF..pp::LAYER_PAINT_REF + 4].copy_from_slice(&l.paint_ref.to_le_bytes());
    }
}

/// The palette `base` names in `colr`: `light` and `dark` the first
/// palette flagged so, else 0; an index past the palettes 0.
fn base_palette(colr: &Colr, base: Base) -> u16 {
    let flagged = |bit: u16| {
        (0..colr.palettes())
            .find(|&p| colr.palette_flags(p) & bit != 0)
            .unwrap_or(0)
    };
    match base {
        Base::Index(i) if i < colr.palettes() => i,
        Base::Index(_) => 0,
        Base::Light => flagged(pp::PALETTE_LIGHT),
        Base::Dark => flagged(pp::PALETTE_DARK),
    }
}

/// The `pals` section: every palette of `colr` with its flags, then one
/// palette for each `derived` item, its base's colours with its overrides.
fn write_palettes(colr: &Colr, derived: &[u8], out: &mut Out) {
    let extra = options::derived(derived, |_| {}).unwrap_or(0);
    let (palettes, entries) = (colr.palettes(), colr.entries());
    out.u16(palettes.saturating_add(extra));
    out.u16(entries);
    for p in 0..palettes {
        out.u16(colr.palette_flags(p));
    }
    for _ in 0..extra {
        out.u16(0);
    }
    let copy = |out: &mut Out, p: u16| {
        let at = out.len;
        for e in 0..entries {
            out.bytes(&colr.palette_colour(p, e).unwrap_or([0; 4]));
        }
        at
    };
    for p in 0..palettes {
        copy(out, p);
    }
    let mut current = None;
    let _ = options::derived(derived, |d| match d {
        Derived::Palette(base) => current = Some(copy(out, base_palette(colr, base))),
        Derived::Colour(e, c) => {
            if let (Some(at), true) = (current, e < entries) {
                if let Some(d) = out
                    .buf
                    .get_mut(at + 4 * usize::from(e)..at + 4 * usize::from(e) + 4)
                {
                    d.copy_from_slice(&c);
                }
            }
        }
    });
    out.align4();
}

/// Write the `pict` section: the picture pack of every glyph in `set`
/// `drawing` draws; glyphs refused are listed in `refused`. The glyphs
/// drawn are marked `COLOUR` in `map`, a word per glyph. `derived` is the
/// `palettes` param: the palettes a `pals` section appends. Every outline
/// is grown by `bold` (fills and clips alike).
#[allow(
    clippy::too_many_arguments,
    reason = "a pack's font, drawing, glyphs, emboldening, limits, palettes and buffers"
)]
pub fn write_pictures(
    font: &Font,
    drawing: Drawing<'_>,
    set: &GlyphSet,
    points: &mut [Point],
    map: &mut [u32],
    refused: &mut Refused,
    bold: &mut Bold,
    limits: Limits,
    derived: &[u8],
    out: &mut Out,
) -> Result<(), BakeError> {
    let glyphs = font.glyphs;
    let map = &mut map[..usize::from(glyphs)];
    map.fill(0);
    // Which glyphs draw: every layer read, its outline a path the consumer
    // takes, its gradients ones the pack states, and its nesting within
    // the consumer's limits.
    let mut entries = 0u32;
    let mut gradients = 0u32;
    for g in 0..glyphs {
        if !set.has(g) || !drawing.has(g) {
            continue;
        }
        let mut fits = true;
        let mut stated = true;
        let mut layers = 0u32;
        let mut commands = 0u32;
        let mut stops = 0usize;
        let mut grads = 0u32;
        let mut nest = Nesting::NONE;
        let walked = drawing.walk(g, &mut |layer: &Layer| {
            layers += 1;
            nest.layer(layer.kind);
            if !layer.has_path() {
                return;
            }
            let (m, grown) = transforms(bold, &layer.m);
            let mut sink = PathSink::new(None, &m);
            if bold
                .outline(font, layer.glyph, points, &grown, &mut sink)
                .is_err()
            {
                sink.bad = true;
            }
            sink.close();
            fits &= sink.within_limits(limits);
            if layer.kind == Kind::Fill {
                commands += sink.commands;
            }
            if let Paint::Gradient(gr) = &layer.paint {
                grads += 1;
                match drawing.gradient_shape(gr) {
                    Ok(shape) => stops = stops.max(shape.stops),
                    Err(_) => stated = false,
                }
            }
        });
        let within = stops <= usize::from(limits.stops)
            && nest.max_depth <= u32::from(limits.depth)
            && nest.max_live <= u32::from(limits.clips);
        match walked {
            Err(r) => refused.push(g, refusal(r)),
            Ok(()) if !stated => refused.push(g, R_GRADIENT),
            Ok(()) if !fits || layers > u32::from(u16::MAX) => refused.push(g, R_PATH),
            Ok(()) if !within => refused.push(g, R_LIMITS),
            // A drawing of no fills, or of empty outlines, draws nothing:
            // the glyph is left out of `cglf`, as one without a drawing is.
            Ok(()) if commands == 0 => {}
            Ok(()) => {
                map[usize::from(g)] |= COLOUR;
                entries += 1;
                gradients += grads;
            }
        }
    }
    // Paint 6 and a `pals` section when the pack holds more than one
    // palette; one palette is resolved into the layers' colours.
    let palettes = match drawing {
        Drawing::Colr(colr) if colr.indexed => Some(colr),
        _ => None,
    };
    let sections = 2 + usize::from(gradients > 0) + usize::from(palettes.is_some());

    let pict = out.len;
    out.bytes(&pp::MAGIC);
    out.u8(0);
    out.u8(0);
    out.u16(sections as u16);
    out.u32(entries);
    out.u32(0);
    let dir = out.reserve(sections * pp::DIR_ENTRY);

    // The path section: its table, then each path as it is first met.
    let paths_at = out.len;
    let count = each_layer(drawing, glyphs, map, |_, _, _, _| {});
    out.u32(count);
    let table = out.reserve(count as usize * 4);
    let mut failed = false;
    each_layer(drawing, glyphs, map, |_, layer, index, new| {
        if !new || failed {
            return;
        }
        out.put_u32(table + index as usize * 4, (out.len - paths_at) as u32);
        let header = out.reserve(vpath::HEADER);
        let (m, grown) = transforms(bold, &layer.m);
        let mut sink = PathSink::new(Some(out), &m);
        failed |= bold
            .outline(font, layer.glyph, points, &grown, &mut sink)
            .is_err();
        sink.close();
        sink.finish(header);
    });
    if out.full {
        return Err(BakeError::Room);
    }
    let paths_len = out.len - paths_at;
    out.align4();

    // The gradient section: a PAINT payload per gradient fill, in layer
    // order.
    let mut flags = 0u8;
    let grad_at = out.len;
    if gradients > 0 {
        out.u32(gradients);
        let table = out.reserve(gradients as usize * 4);
        let mut k = 0usize;
        each_layer(drawing, glyphs, map, |_, layer, _, _| {
            let Paint::Gradient(g) = &layer.paint else {
                return;
            };
            let Ok(shape) = drawing.gradient_shape(g) else {
                failed = true;
                return;
            };
            out.put_u32(table + 4 * k, (out.len - grad_at) as u32);
            k += 1;
            let at = out.reserve(shape.len());
            match out
                .buf
                .get_mut(at..at + shape.len())
                .map(|p| drawing.write_gradient(g, p))
            {
                Some(Ok(true)) => flags |= pp::FLAG_PALETTES,
                Some(Ok(false)) | None => {}
                Some(Err(_)) => failed = true,
            }
        });
        if out.full {
            return Err(BakeError::Room);
        }
        failed |= k as u32 != gradients;
    }
    let grad_len = out.len - grad_at;
    out.align4();

    // The entries: each glyph's view box, the bounds of its fills' paths,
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
    let mut gradient = 0usize;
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
    each_layer(drawing, glyphs, map, |g, layer, index, _| {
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
        if layer.kind == Kind::Fill {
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
        }
        let l = match layer.kind {
            Kind::GroupBegin => {
                flags |= pp::FLAG_GROUPS;
                pp::Layer::group_begin(255)
            }
            Kind::GroupEnd => pp::Layer::group_end(),
            Kind::Clip => {
                flags |= pp::FLAG_CLIPS;
                pp::Layer::clip(index, vd::RULE_NONZERO)
            }
            Kind::Fill => {
                let fill = pp::Layer::fill(index, pp::MODE_NONZERO, [0; 4]);
                match layer.paint {
                    Paint::Solid(c) => pp::Layer::fill(index, pp::MODE_NONZERO, c),
                    Paint::Current => fill.current(),
                    Paint::CurrentAlpha(a) => fill.current_alpha(a),
                    Paint::Palette { entry, alpha } => {
                        flags |= pp::FLAG_PALETTES;
                        fill.palette(entry, alpha)
                    }
                    Paint::Gradient(_) => {
                        let at = grad_at + 4 + 4 * gradient;
                        gradient += 1;
                        let offset = out
                            .buf
                            .get(at..at + 4)
                            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                            .unwrap_or(0);
                        let kind = out
                            .buf
                            .get(grad_at + offset as usize)
                            .copied()
                            .unwrap_or(vd::PAINT_LINEAR);
                        flags |= if kind == vd::PAINT_SWEEP {
                            pp::FLAG_SWEEPS
                        } else {
                            pp::FLAG_GRADIENTS
                        };
                        fill.gradient(kind, offset)
                    }
                }
            }
        };
        let at = out.reserve(pp::LAYER);
        put_layer(out, at, &l);
        layers = layers.saturating_add(1);
    });
    if current.is_some() {
        finish(out, entry_at, layers, boxes, any);
    }
    let ents_len = out.len - ents_at;
    out.align4();

    // The palettes.
    let pals_at = out.len;
    if let Some(colr) = palettes {
        write_palettes(colr, derived, out);
    }
    let pals_len = out.len - pals_at;
    if out.full {
        return Err(BakeError::Room);
    }
    if failed || k as u32 != entries {
        return Err(BakeError::Picture);
    }
    let mut i = 0;
    for (tag, at, len) in [
        (pp::TAG_ENTRIES, ents_at, ents_len),
        (pp::TAG_GRADIENTS, grad_at, grad_len),
        (pp::TAG_PALETTES, pals_at, pals_len),
        (pp::TAG_PATHS, paths_at, paths_len),
    ] {
        if len == 0 && tag != pp::TAG_ENTRIES && tag != pp::TAG_PATHS {
            continue;
        }
        out.put_u32(dir + i * pp::DIR_ENTRY, tag);
        out.put_u32(dir + i * pp::DIR_ENTRY + 4, (at - pict) as u32);
        out.put_u32(dir + i * pp::DIR_ENTRY + 8, len as u32);
        i += 1;
    }
    if let Some(b) = out.buf.get_mut(pict + pp::OFF_FLAGS) {
        *b = flags;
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
