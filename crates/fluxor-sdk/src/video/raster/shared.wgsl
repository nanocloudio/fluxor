// What the two forms of the shader that draws a scene (`scene.rs`) share: a
// square of the surface an instance, each pixel from the items that reach its
// square.
//
// The build puts the translations of `rules.rs` and `layout.rs` before this
// file, and one form behind it: `scene.wgsl`, which draws any square from its
// list, or `plain.wgsl`, which draws a plain one (`layout`) from items that
// travel with it. What a pixel becomes is said in the rules, and how an item
// asks them, here: a form says only how it comes by an item, and in which order
// its parts apply.

@group(0) @binding(0) var<storage, read> records: array<vec4<u32>>;
@group(0) @binding(1) var<storage, read> lists: array<u32>;
@group(0) @binding(2) var texels: texture_2d_array<u32>;
@group(0) @binding(3) var marks: texture_2d_array<u32>;

// ── A square ────────────────────────────────────────────────────────────

// Where the `n`th square is, in squares.
fn square_at(n: u32) -> vec2<u32> {
    let across = lists[3] & LISTS_ACROSS;
    return halves(lists[2]) + vec2<u32>(n % across, n / across);
}

// Whether the `n`th square is one the form that says `full`, SQUARE_FULL or 0,
// draws.
fn drawn(n: u32, full: u32) -> bool {
    return (lists[LISTS_HEAD + n] & SQUARE_FULL) == full;
}

// A corner of the `n`th square on the target. All four of one that is not
// `drawn` lie in one point, and it has no pixel.
fn corner_at(n: u32, corner: u32, full: u32) -> vec4<f32> {
    if (!drawn(n, full)) {
        return vec4<f32>(0.0, 0.0, 0.0, 1.0);
    }
    let surface = vec2<u32>(lists[0], lists[1]);
    let p = min((square_at(n) + vec2<u32>(corner & 1u, corner >> 1u)) * SQUARE, surface);
    let at = vec2<f32>(p) / vec2<f32>(surface);
    return vec4<f32>(at.x * 2.0 - 1.0, 1.0 - at.y * 2.0, 0.0, 1.0);
}

// The `n`th square's part of `lists`: where it starts and where it ends.
fn list_of(n: u32) -> vec2<u32> {
    return vec2<u32>(
        lists[LISTS_HEAD + n] & ~SQUARE_FULL,
        lists[LISTS_HEAD + n + 1u] & ~SQUARE_FULL,
    );
}

// ── Words ───────────────────────────────────────────────────────────────

fn halves(v: u32) -> vec2<u32> {
    return vec2<u32>(v & 0xffffu, v >> 16u);
}

fn bytes(v: u32) -> vec4<u32> {
    return vec4<u32>(v & 255u, (v >> 8u) & 255u, (v >> 16u) & 255u, v >> 24u);
}

// What `bytes` reads as `v`, whose values are 255 at most.
fn word_of(v: vec4<u32>) -> u32 {
    return v.x | (v.y << 8u) | (v.z << 16u) | (v.w << 24u);
}

fn ints(unit: u32) -> vec4<i32> {
    return vec4<i32>(records[unit]);
}

// ── What an item covers ─────────────────────────────────────────────────

// Whether the item of `head` and `entry` measures its own shape: not where it
// covers the whole square, nor where a mark is its coverage.
fn measures(head: u32, entry: u32) -> bool {
    return (entry & ENTRY_WHOLE) == 0u && (head & ITEM_EDGES) != 0u
        && ((head & ITEM_JOINT) != 0u || (head & ITEM_MARK) == 0u);
}

// The unit behind its own shape's: where a ring's inner box is.
fn past_edges(unit: u32, head: u32) -> u32 {
    let round = (head & ITEM_ROUND) != 0u;
    return unit + 2u + select(0u, select(1u, 2u, round), (head & ITEM_EDGES) != 0u);
}

// The shape of `edges` whose corners have `radii`.
fn shape_of(edges: vec4<i32>, radii: vec4<i32>) -> Shape {
    let r = array<vec2<i32>, 4>(radii.xx, radii.yy, radii.zz, radii.ww);
    return Shape(edges.x, edges.y, edges.z, edges.w, r, any(radii != vec4<i32>(0i)), true);
}

// What is left of the coverage `c` outside a ring's inner box, which covers
// `inner` of the pixel.
fn ringed(c: u32, inner: u32) -> u32 {
    return c - min(c, inner);
}

// Where the texel is of the pixel `n` into the item of `head`, from the item's
// place: along an axis on which its texels are alike the first ones serve.
fn texel_at(head: u32, n: vec2<u32>) -> vec2<u32> {
    let level = vec2<u32>(head) & vec2<u32>(ITEM_LEVEL_X, ITEM_LEVEL_Y);
    return select(n, vec2<u32>(0u), level != vec2<u32>(0u));
}

// ── What becomes of the pixel ───────────────────────────────────────────
//
// From one item to the next a pixel is one word, `word_of` its four values: no
// rule makes one above 255, and a GPU has few registers for a shader this long.

// What a pixel begins as, by the lists' LISTS_*.
fn begun(head: u32) -> u32 {
    return select(0xff000000u, 0u, (head & LISTS_CLEAR) != 0u);
}

// What the target is given of one once all is drawn.
fn given(word: u32, head: u32) -> vec4<f32> {
    var px = bytes(word);
    let a = px.w;
    if ((head & LISTS_STRAIGHT) != 0u && a != 0u && a != 255u) {
        px = vec4<u32>(
            unpremultiplied(px.x, a),
            unpremultiplied(px.y, a),
            unpremultiplied(px.z, a),
            a,
        );
    }
    return vec4<f32>(px) / 255.0;
}

// `ink`, a straight colour, through the coverage `c` over the pixel `on`: a
// premultiplied one on what began clear, and an opaque one otherwise.
fn inked(on: vec4<u32>, ink: vec4<u32>, c: u32, on_clear: bool) -> vec4<u32> {
    let a = div255(ink.w * c);
    if (on_clear) {
        return solid_premultiplied(on, ink, a);
    }
    return solid(on, ink, a);
}

// A straight texel as an ink: its alpha through the item's own and the frame's.
fn ink_of(v: vec4<u32>, own: u32, alpha: u32) -> vec4<u32> {
    return vec4<u32>(v.xyz, div255(div255(own * v.w) * alpha));
}

// A premultiplied texel through an alpha and a coverage, one after the other.
fn sheer(v: vec4<u32>, alpha: u32, c: u32) -> vec4<u32> {
    return scaled(scaled(v, alpha), c);
}

// Such a one over the pixel `on`. One of no alpha leaves it.
fn laid(on: vec4<u32>, v: vec4<u32>) -> vec4<u32> {
    if (v.w == 0u) {
        return on;
    }
    return sampled(on, v);
}
