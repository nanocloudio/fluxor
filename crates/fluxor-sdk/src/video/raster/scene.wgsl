// The full form of the shader that draws a scene: any square, each pixel from
// the list of the items that reach it. `shared.wgsl` is before this file. Here
// is how a record is read, in which order its parts apply, and the things each
// machine has its own way to do: read a texel, read a mark, divide small
// numbers.

// Whether the pixel is premultiplied, on what began clear: all along, or while
// the items of a group are painted. And what the group is laid over.
var<private> clear: bool;
var<private> kept: u32;

struct Corner {
    @builtin(position) at: vec4<f32>,
    // The square's part of `lists`, from and to, and the head's LISTS_*.
    @location(0) @interpolate(flat) list: vec3<u32>,
}

@vertex
fn main(@builtin(vertex_index) corner: u32, @builtin(instance_index) n: u32) -> Corner {
    var out: Corner;
    out.at = corner_at(n, corner, SQUARE_FULL);
    out.list = vec3<u32>(list_of(n), lists[3]);
    return out;
}

@fragment
fn fs(in: Corner) -> @location(0) vec4<f32> {
    let p = vec2<i32>(in.at.xy);
    let on_clear = (in.list.z & LISTS_CLEAR) != 0u;
    clear = on_clear;
    var word = begun(in.list.z);
    for (var i = in.list.x; i < in.list.y; i += 1u) {
        word = item(lists[i], p, on_clear, word);
    }
    return given(word, in.list.z);
}

// What the shape at `unit` covers of pixel `p`: its edges, and what its
// corners are when `round`.
fn covers(unit: u32, round: bool, p: vec2<i32>) -> u32 {
    let edges = ints(unit);
    var radii = vec4<i32>(0i);
    if (round) {
        radii = ints(unit + 1u);
    }
    let at = vec4<u32>(radii);
    if ((at.x & CORNERS_MARKED) != 0u) {
        let before = p < vec2<i32>(halves(at.x & ~CORNERS_MARKED));
        let past = p >= vec2<i32>(halves(at.y));
        if (all(before | past)) {
            if (any(p * 64i + 64i <= edges.xy) || any(p * 64i >= edges.zw)) {
                return 0u;
            }
            let words = select(at.ww, at.zz, before);
            let mark = (vec2<u32>(p) + vec2<u32>(words.x, words.y >> 12u)) & vec2<u32>(CORNERS_AT);
            return textureLoad(marks, mark, at.z >> 24u, 0).x;
        }
        radii = vec4<i32>(0i);
    }
    return coverage(shape_of(edges, radii), p.x, p.y);
}

// `x / d` rounded down, for `x` below 2^31 and a quotient below 2^20: the
// float quotient is at most one out.
fn quotient(x: u32, d: u32) -> u32 {
    let q = u32(f32(x) / f32(d));
    let rest = i32(x - q * d);
    if (rest < 0i) {
        return q - 1u;
    }
    if (rest >= i32(d)) {
        return q + 1u;
    }
    return q;
}

// The source position `n` pixels along `steps`, a unit of ITEM_SCALED.
fn along(steps: vec4<u32>, d: u32, n: u32) -> i32 {
    return i32(steps.x + n * steps.z + quotient(steps.y + n * steps.w, d));
}

// The premultiplied value of a scaled picture `n` pixels into its box.
fn stretched(unit: u32, smooth_: bool, place: vec2<u32>, layer: u32, n: vec2<u32>) -> vec4<u32> {
    let by = records[unit + 2u];
    let last = vec2<i32>(halves(by.z));
    let x = taps(along(records[unit], by.x, n.x), last.x + 1i, smooth_);
    let y = taps(along(records[unit + 1u], by.y, n.y), last.y + 1i, smooth_);
    let at = vec2<i32>(place);
    let t00 = textureLoad(texels, at + vec2<i32>(x.first, y.first), layer, 0);
    if (x.weight == 0u && y.weight == 0u) {
        return t00;
    }
    return bilinear(
        t00,
        textureLoad(texels, at + vec2<i32>(x.second, y.first), layer, 0),
        textureLoad(texels, at + vec2<i32>(x.first, y.second), layer, 0),
        textureLoad(texels, at + vec2<i32>(x.second, y.second), layer, 0),
        x.weight,
        y.weight,
    );
}

// Pixel `p`, which is `below`, once the item of `entry` is painted: over
// premultiplied pixels when `clear`, and opaque ones otherwise. Outside a group
// they are the first when `on_clear`.
fn item(entry: u32, p: vec2<i32>, on_clear: bool, below: u32) -> u32 {
    let unit = entry & ENTRY_UNIT;
    let first = records[unit];
    let second = records[unit + 1u];
    let head = first.x;
    let start = vec2<i32>(halves(first.y));
    let whole = (entry & ENTRY_WHOLE) != 0u;
    if (!whole && (any(p < start) || any(p >= vec2<i32>(halves(first.z))))) {
        return below;
    }
    var under = below;
    if ((head & ITEM_GROUP) != 0u) {
        if ((head & ITEM_TEXELS) == 0u) {
            kept = below;
            clear = true;
            return 0u;
        }
        under = kept;
        clear = on_clear;
    }
    let n = vec2<u32>(p - start);
    let joint = (head & ITEM_JOINT) != 0u;
    let round = (head & ITEM_ROUND) != 0u;
    // The parts the record has, one after another.
    let edges = unit + 2u;
    let hole = past_edges(unit, head);
    let sides = hole + select(0u, 2u, (head & ITEM_RING) != 0u);
    let steps = sides + select(0u, 3u, (head & ITEM_SIDES) != 0u);

    var mark = 255u;
    if ((head & ITEM_MARK) != 0u) {
        mark = textureLoad(marks, halves(second.z) + n, (second.w >> 8u) & 255u, 0).x;
    }
    var c = select(mark, 255u, joint);
    // Its own shape, unless a mark is its coverage, less that of its hole,
    // through each shape that clips it: all measured in one place.
    let own = measures(head, entry);
    let clips = select((head >> 16u) & 255u, 0u, (entry & ENTRY_CLEAR) != 0u);
    for (var i = select(1u, 0u, own); i < 2u + clips && c != 0u; i += 1u) {
        var at = second.x + 2u * (i - 2u);
        if (i == 0u) {
            at = edges;
        } else if (i == 1u) {
            if ((head & ITEM_RING) == 0u) {
                continue;
            }
            at = hole;
        }
        let covered = covers(at, i != 0u || round, p);
        if (i == 1u) {
            c = ringed(c, covered);
        } else {
            c = div255(c * covered);
        }
    }
    if ((entry & ENTRY_CLEAR) == 0u) {
        let masks = second.x + 2u * clips;
        let end = masks + 2u * (head >> 24u);
        for (var at = masks; at < end && c != 0u; at += 2u) {
            let box = ints(at) >> vec4<u32>(6u);
            if (any(p < box.xy) || any(p >= box.zw)) {
                return under;
            }
            let place = records[at + 1u];
            let there = vec2<i32>(halves(place.x)) + p - box.xy;
            c = div255(c * textureLoad(marks, there, place.y, 0).x);
        }
    }
    if (c == 0u) {
        return under;
    }

    // Its one colour, or two: those of the sides that share the pixel.
    var a = vec4<u32>(0u, 0u, 0u, 255u);
    var b = vec4<u32>(0u);
    if ((head & ITEM_TEXELS) == 0u) {
        a = bytes(first.w);
    }
    var share = Shares(0u, c, 0u, 0u, false);
    if ((head & ITEM_SIDES) != 0u) {
        let none = vec4<i32>(0i);
        let corners = records[sides + 2u];
        let ring = Ring(
            shape_of(ints(edges), none),
            shape_of(ints(hole), none),
            ints(sides),
            bytes(corners.x),
            corners.y,
        );
        share = shares(ring, owner(ring, p.x, p.y), c);
        a = bytes(records[sides + 1u][share.first]);
        b = bytes(records[sides + 1u][share.second]);
    }
    if ((head & ITEM_TEXELS) != 0u) {
        let layer = second.w & 255u;
        let place = halves(second.y);
        let alpha = second.w >> 16u;
        var v: vec4<u32>;
        if ((head & ITEM_GROUP) != 0u) {
            v = bytes(below);
        } else if ((head & ITEM_SCALED) == 0u) {
            v = textureLoad(texels, place + texel_at(head, n), layer, 0);
        } else {
            v = stretched(steps, (head & ITEM_SMOOTH) != 0u, place, layer, n);
        }
        if ((head & ITEM_STRAIGHT) == 0u) {
            var by = div255(a.w * alpha);
            if (joint) {
                by = div255(div255(alpha * c) * mark);
                share.c1 = 255u;
            }
            a = sheer(v, by, share.c1);
            b = sheer(v, div255(b.w * alpha), share.c2);
            if (share.joined) {
                a = pair(a, b);
                b = vec4<u32>(0u);
            }
            return word_of(laid(laid(bytes(under), a), b));
        }
        a = ink_of(v, a.w, alpha);
        b = ink_of(v, b.w, alpha);
    }
    let on = bytes(under);
    if ((head & ITEM_HOLE) != 0u) {
        return word_of(cleared(on, div255(a.w * c)));
    }
    if (share.joined) {
        let a1 = div255(a.w * share.c1);
        let a2 = div255(b.w * share.c2);
        if (clear) {
            return word_of(solid_pair_premultiplied(on, a, a1, b, a2));
        }
        return word_of(solid_pair(on, a, a1, b, a2));
    }
    let px = inked(on, a, share.c1, clear);
    if (share.c2 == 0u) {
        return word_of(px);
    }
    return word_of(inked(px, b, share.c2, clear));
}
