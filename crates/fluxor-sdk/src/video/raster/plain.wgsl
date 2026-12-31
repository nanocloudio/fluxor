// The light form of the shader that draws a scene: a plain square (`layout`),
// whose few items travel with it. The first stage reads the square's list and
// the records, once for each corner of the square; a pixel reads neither.
// `shared.wgsl` is before this file, and one line behind it, which says what
// the lists' head says of every pixel:
//
//     const GIVEN: u32 = 0u | LISTS_CLEAR | LISTS_STRAIGHT;
//
// An item travels as three words. Its box is what of it is in the square, in
// pixels from the square's corner, and a place is `x | y << 12 | layer << 24`,
// as a corner's marks are.
//
//     x0 | y0 << 4 | last x << 8 | last y << 12 | shape << 16 | HERE_* | alpha << 24
//     its colour, or with HERE_TEXELS the place of the texel at x0, y0
//     with HERE_MARK the place of the mark at x0, y0
//
// `shape` counts from 1; 0 is an item that measures none. With HERE_RING the
// inner box is the next one. A shape travels as four words: its edges, in fx
// from the square's corner, `x0 | y0 << 16, x1 | y1 << 16`, and its radii. An
// edge too far off for sixteen bits is moved nearer, which no pixel of the
// square can tell (PLAIN_RADIUS).

// It covers what its shape does and the next one does not.
const HERE_RING: u32 = 0x80000u;
// Its coverage is a mark.
const HERE_MARK: u32 = 0x100000u;
// Its colour is a texel.
const HERE_TEXELS: u32 = 0x200000u;
// The texel is a straight colour.
const HERE_STRAIGHT: u32 = 0x400000u;
// No item: it begins at the last column and ends at the first.
const NOWHERE: u32 = 0xfu;

struct Corner {
    @builtin(position) at: vec4<f32>,
    @location(0) @interpolate(flat) i0: vec3<u32>,
    @location(1) @interpolate(flat) i1: vec3<u32>,
    @location(2) @interpolate(flat) i2: vec3<u32>,
    @location(3) @interpolate(flat) i3: vec3<u32>,
    @location(4) @interpolate(flat) i4: vec3<u32>,
    @location(5) @interpolate(flat) i5: vec3<u32>,
    @location(6) @interpolate(flat) i6: vec3<u32>,
    @location(7) @interpolate(flat) i7: vec3<u32>,
    @location(8) @interpolate(flat) s0: vec4<u32>,
    @location(9) @interpolate(flat) s1: vec4<u32>,
    @location(10) @interpolate(flat) s2: vec4<u32>,
    @location(11) @interpolate(flat) s3: vec4<u32>,
}

// ── Once for each corner of the square ──────────────────────────────────

// The shapes the square's items measure, in the order of the items: twice the
// unit of each, and one more where its radii follow. And how many there are.
var<private> found: vec4<u32>;
var<private> count: u32;

fn find(unit: u32, round: bool) {
    found[count & 3u] = (unit << 1u) | select(0u, 1u, round);
    count += 1u;
}

// A place in a texture as one word, and back.
fn packed(at: vec2<u32>, layer: u32) -> u32 {
    return at.x | (at.y << 12u) | (layer << 24u);
}

fn place(at: u32) -> vec2<u32> {
    return vec2<u32>(at & CORNERS_AT, (at >> 12u) & CORNERS_AT);
}

// The `i`th item of `list` as it travels with the square whose first pixel is
// `corner`; NOWHERE past the last. It is called for one after another.
fn carried(list: vec2<u32>, i: u32, corner: vec2<u32>) -> vec3<u32> {
    if (list.x + i >= list.y) {
        return vec3<u32>(NOWHERE, 0u, 0u);
    }
    let entry = lists[list.x + i];
    let unit = entry & ENTRY_UNIT;
    let first = records[unit];
    let second = records[unit + 1u];
    let head = first.x;
    // What of its box is in the square, and how far into the box that begins.
    let start = halves(first.y);
    let low = max(start, corner);
    let into = low - start;
    let p0 = low - corner;
    let p1 = min(halves(first.z), corner + vec2<u32>(SQUARE)) - corner - vec2<u32>(1u);
    var here = p0.x | (p0.y << 4u) | (p1.x << 8u) | (p1.y << 12u) | ((second.w >> 16u) << 24u);
    if (measures(head, entry)) {
        find(unit + 2u, (head & ITEM_ROUND) != 0u);
        here |= count << 16u;
        if ((head & ITEM_RING) != 0u) {
            find(past_edges(unit, head), true);
            here |= HERE_RING;
        }
    }
    var colour = first.w;
    if ((head & ITEM_TEXELS) != 0u) {
        colour = packed(halves(second.y) + texel_at(head, into), second.w & 255u);
        here |= HERE_TEXELS | select(0u, HERE_STRAIGHT, (head & ITEM_STRAIGHT) != 0u);
    }
    if ((head & ITEM_MARK) != 0u) {
        here |= HERE_MARK;
    }
    return vec3<u32>(here, colour, packed(halves(second.z) + into, (second.w >> 8u) & 255u));
}

// The shape one of `found` names as it travels with the square whose first
// pixel is `corner`; for 0 none, which covers nothing.
fn moved(at: u32, corner: vec2<u32>) -> vec4<u32> {
    if (at == 0u) {
        return vec4<u32>(0u);
    }
    let by = vec2<i32>(corner * 64u);
    let edges = clamp(ints(at >> 1u) - by.xyxy, vec4<i32>(-32768i), vec4<i32>(32767i));
    var radii = vec4<u32>(0u);
    if ((at & 1u) != 0u) {
        radii = records[(at >> 1u) + 1u];
    }
    let e = vec4<u32>(edges) & vec4<u32>(0xffffu);
    return vec4<u32>(
        e.x | (e.y << 16u),
        e.z | (e.w << 16u),
        radii.x | (radii.y << 16u),
        radii.z | (radii.w << 16u),
    );
}

@vertex
fn main(@builtin(vertex_index) corner: u32, @builtin(instance_index) n: u32) -> Corner {
    var out: Corner;
    out.at = corner_at(n, corner, 0u);
    if (!drawn(n, 0u)) {
        return out;
    }
    let list = list_of(n);
    let first = square_at(n) * SQUARE;
    out.i0 = carried(list, 0u, first);
    out.i1 = carried(list, 1u, first);
    out.i2 = carried(list, 2u, first);
    out.i3 = carried(list, 3u, first);
    out.i4 = carried(list, 4u, first);
    out.i5 = carried(list, 5u, first);
    out.i6 = carried(list, 6u, first);
    out.i7 = carried(list, 7u, first);
    out.s0 = moved(found.x, first);
    out.s1 = moved(found.y, first);
    out.s2 = moved(found.z, first);
    out.s3 = moved(found.w, first);
    return out;
}

// ── Once a pixel ────────────────────────────────────────────────────────

// What a shape that travelled covers of pixel `p` of the square.
fn covers(shape: vec4<u32>, p: vec2<u32>) -> u32 {
    let by = vec2<u32>(16u);
    let x = vec2<i32>(shape.xy << by) >> by;
    let y = vec2<i32>(shape.xy) >> by;
    let radii = vec4<i32>(vec4<u32>(halves(shape.z), halves(shape.w)));
    return coverage(shape_of(vec4<i32>(x.x, y.x, x.y, y.y), radii), i32(p.x), i32(p.y));
}

// Pixel `p` of the square, which is `below`, once `item` is painted. The four
// of `c` are what the square's shapes cover of it.
fn painted(item: vec3<u32>, p: vec2<u32>, c: vec4<u32>, below: u32) -> u32 {
    let here = item.x;
    let p0 = vec2<u32>(here & 15u, (here >> 4u) & 15u);
    let p1 = vec2<u32>((here >> 8u) & 15u, (here >> 12u) & 15u);
    if (any(p < p0) || any(p > p1)) {
        return below;
    }
    let n = p - p0;
    let shape = (here >> 16u) & 7u;
    var k = 255u;
    if ((here & HERE_MARK) != 0u) {
        k = textureLoad(marks, place(item.z) + n, item.z >> 24u, 0).x;
    } else if (shape != 0u) {
        k = c[(shape - 1u) & 3u];
        if ((here & HERE_RING) != 0u) {
            k = ringed(k, c[shape & 3u]);
        }
    }
    if (k == 0u) {
        return below;
    }
    let on = bytes(below);
    let alpha = here >> 24u;
    var ink = bytes(item.y);
    if ((here & HERE_TEXELS) != 0u) {
        let v = textureLoad(texels, place(item.y) + n, item.y >> 24u, 0);
        if ((here & HERE_STRAIGHT) == 0u) {
            return word_of(laid(on, sheer(v, alpha, k)));
        }
        ink = ink_of(v, 255u, alpha);
    }
    return word_of(inked(on, ink, k, (GIVEN & LISTS_CLEAR) != 0u));
}

@fragment
fn fs(in: Corner) -> @location(0) vec4<f32> {
    let p = vec2<u32>(in.at.xy) & vec2<u32>(SQUARE - 1u);
    // Before any item: what the shapes are measured from is then done with.
    let c = vec4<u32>(covers(in.s0, p), covers(in.s1, p), covers(in.s2, p), covers(in.s3, p));
    var word = begun(GIVEN);
    word = painted(in.i0, p, c, word);
    word = painted(in.i1, p, c, word);
    word = painted(in.i2, p, c, word);
    // Most squares of a page have no more.
    if (in.i3.x == NOWHERE) {
        return given(word, GIVEN);
    }
    word = painted(in.i3, p, c, word);
    word = painted(in.i4, p, c, word);
    word = painted(in.i5, p, c, word);
    word = painted(in.i6, p, c, word);
    word = painted(in.i7, p, c, word);
    return given(word, GIVEN);
}
