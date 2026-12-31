// Puts together what a display shows (`stage::Scene`), each pixel by itself:
// black, the layers from the bottom, and the picture on top.
//
// The build puts the translation of the rasteriser's `rules.rs` before this
// file. What a pixel becomes is said there; here is only which picture has it,
// in which order they lie, and how a texel is read. `stage::Lie` says what is
// in `places` and `words`.
//
// Each step is a pass or a draw of its own, so that a pixel costs what it
// needs and no more:
//
// - `one_point` and `averaged` draw a layer that is scaled, by itself, into a
//   picture the size of its box;
// - `shown` puts all of it together, one texel of each picture it needs;
// - `cut` does so again where the corner of a layer is cut, over what `shown`
//   drew there.
//
// V3D's compiler finds no registers for one shader that does all of it.

// What is the same for every pixel: the first of the words. A target may have
// several pixels for each of the display's, `places[0].y` of them each way.
@group(0) @binding(0) var<uniform> places: array<vec4<u32>, 17>;
// All of the words. After the places come the taps.
@group(0) @binding(1) var<storage, read> words: array<u32>;

// `one_point` and `averaged`: the layer's picture.
@group(1) @binding(0) var source: texture_2d<f32>;

// `shown` and `cut`: the picture on top, and the layers from the bottom, each
// its own picture or what it was drawn into by itself. Of a layer that is not
// there, any.
@group(1) @binding(0) var on_top: texture_2d<f32>;
@group(1) @binding(1) var layer0: texture_2d<f32>;
@group(1) @binding(2) var layer1: texture_2d<f32>;
@group(1) @binding(3) var layer2: texture_2d<f32>;
@group(1) @binding(4) var layer3: texture_2d<f32>;

// `stage::Over`.
const OVER_OPAQUE: u32 = 0u;
const OVER_STRAIGHT: u32 = 1u;

// The fours of words before the first layer's, those each layer has, and how
// many layers have a place.
const HEAD: u32 = 1u;
const EACH: u32 = 4u;
const LAYERS: u32 = 4u;

// One triangle that reaches past every pixel there is, by its corner `i`.
fn beyond(i: u32) -> vec4<f32> {
    return vec4<f32>(f32(i & 1u) * 4.0 - 1.0, f32(i >> 1u) * 4.0 - 1.0, 0.0, 1.0);
}

@vertex
fn everywhere(@builtin(vertex_index) i: u32) -> @builtin(position) vec4<f32> {
    return beyond(i);
}

struct Scaled {
    @builtin(position) at: vec4<f32>,
    // How many samples a pixel is the mean of, across and down, and the words
    // at which the taps of the columns and of the rows begin.
    @location(0) @interpolate(flat) by: vec4<u32>,
}

// The instance is the layer's place among the layers.
@vertex
fn by_itself(@builtin(vertex_index) i: u32, @builtin(instance_index) n: u32) -> Scaled {
    return Scaled(beyond(i), places[HEAD + EACH * n + 2u]);
}

// A layer from the top left corner of its box on, one sample a pixel.
@fragment
fn one_point(in: Scaled) -> @location(0) vec4<f32> {
    let n = vec2<u32>(in.at.xy);
    return opaque(mixed(words[in.by.z + n.x], words[in.by.w + n.y]));
}

// The same, each pixel the mean of its samples.
@fragment
fn averaged(in: Scaled) -> @location(0) vec4<f32> {
    let n = vec2<u32>(in.at.xy);
    let across = in.by.x;
    let down = in.by.y;
    let column = in.by.z + n.x * across;
    let row = in.by.w + n.y * down;
    var sum = vec4<u32>(0u, 0u, 0u, 0u);
    for (var j = 0u; j < down; j += 1u) {
        let y = words[row + j];
        for (var i = 0u; i < across; i += 1u) {
            let x = words[column + i];
            if (((x | y) >> 24u) == 0u) {
                // `bilinear` gives the first of the four back.
                sum += texel(vec2<i32>(vec2<u32>(x & 0xffffu, y & 0xffffu)));
            } else {
                sum += mixed(x, y);
            }
        }
    }
    return opaque(area_mean(sum, across * down));
}

// The value of the source at the taps `x` and `y` (`stage::Axis::taps`).
fn mixed(x: u32, y: u32) -> vec4<u32> {
    let first = vec2<i32>(vec2<u32>(x & 0xffffu, y & 0xffffu));
    let second = first + vec2<i32>(vec2<u32>((x >> 16u) & 1u, (y >> 16u) & 1u));
    return bilinear(
        texel(first),
        texel(vec2<i32>(second.x, first.y)),
        texel(vec2<i32>(first.x, second.y)),
        texel(second),
        x >> 24u,
        y >> 24u,
    );
}

fn texel(at: vec2<i32>) -> vec4<u32> {
    return bytes(textureLoad(source, at, 0));
}

// The four bytes of a texel.
fn bytes(texel: vec4<f32>) -> vec4<u32> {
    return vec4<u32>(texel * 255.0 + 0.5);
}

// A layer is opaque, whatever its picture says, and so is what a display shows.
fn opaque(px: vec4<u32>) -> vec4<f32> {
    return vec4<f32>(vec4<u32>(px.xyz, 255u)) / 255.0;
}

// The display's pixel at `at` of the target.
fn pixel(at: vec4<f32>) -> vec2<i32> {
    // V3D has no division of whole numbers. This one is exact: the middle of a
    // pixel is never near the edge of one of the display's.
    return vec2<i32>(at.xy / f32(places[0].y));
}

@fragment
fn shown(@builtin(position) at: vec4<f32>) -> @location(0) vec4<f32> {
    let p = pixel(at);
    let over = bytes(textureLoad(on_top, p, 0));
    if (places[0].x == OVER_OPAQUE || over.w == 255u) {
        return opaque(over);
    }
    return opaque(topped(beneath(p), over));
}

// `px` with the picture on top over it, whose texel there is `over`.
fn topped(px: vec4<u32>, over: vec4<u32>) -> vec4<u32> {
    if (places[0].x == OVER_STRAIGHT) {
        return solid(px, over, over.w);
    }
    return sampled(px, over);
}

// What is under the picture on top at `p`, no corner cut: the uppermost layer
// that is there hides the rest.
fn beneath(p: vec2<i32>) -> vec4<u32> {
    if (within(3u, p)) {
        return of_layer(layer3, 3u, p);
    }
    if (within(2u, p)) {
        return of_layer(layer2, 2u, p);
    }
    if (within(1u, p)) {
        return of_layer(layer1, 1u, p);
    }
    if (within(0u, p)) {
        return of_layer(layer0, 0u, p);
    }
    return vec4<u32>(0u, 0u, 0u, 255u);
}

// Whether `p` is in the box of layer `n`. That of one that is not there is
// empty.
fn within(n: u32, p: vec2<i32>) -> bool {
    let edges = vec4<i32>(places[HEAD + EACH * n]);
    return all(p >= edges.xy) && all(p < edges.zw);
}

// The texel of layer `n`, which `picture` has, at `p`.
fn of_layer(picture: texture_2d<f32>, n: u32, p: vec2<i32>) -> vec4<u32> {
    let shift = vec2<i32>(places[HEAD + EACH * n + 3u].xy);
    return vec4<u32>(bytes(textureLoad(picture, p + shift, 0)).xyz, 255u);
}

@fragment
fn cut(@builtin(position) at: vec4<f32>) -> @location(0) vec4<f32> {
    let p = pixel(at);
    // What each layer covers of the pixel, a byte each, the lowest layer's
    // first.
    var parts = 0u;
    for (var n = 0u; n < LAYERS; n += 1u) {
        if (within(n, p)) {
            parts |= covered(n, p) << (8u * n);
        }
    }
    var px = vec4<u32>(0u, 0u, 0u, 255u);
    px = with_layer(px, layer0, 0u, p, parts);
    px = with_layer(px, layer1, 1u, p, parts);
    px = with_layer(px, layer2, 2u, p, parts);
    px = with_layer(px, layer3, 3u, p, parts);
    return opaque(topped(px, bytes(textureLoad(on_top, p, 0))));
}

// `px`, with layer `n` over it through its byte of `parts`.
fn with_layer(
    px: vec4<u32>,
    picture: texture_2d<f32>,
    n: u32,
    p: vec2<i32>,
    parts: u32,
) -> vec4<u32> {
    let part = (parts >> (8u * n)) & 255u;
    if (part == 0u) {
        return px;
    }
    return sampled(px, scaled(of_layer(picture, n, p), part));
}

// What of pixel `p`, which is in its box, layer `n` covers: `coverage` for a
// corner of any radius. The box is of whole pixels, so no edge takes a part of
// what its corner leaves. The corner is the first whose arc's centre lies
// further in than the pixel's by both axes, `d` by how much. Opposite corners
// may both have a pixel, those of 100 in a box of 100 every one of it, so the
// order says which it is, and is `coverage_at`'s: top left, top right, bottom
// right, bottom left.
fn covered(n: u32, p: vec2<i32>) -> u32 {
    let edges = vec4<i32>(places[HEAD + EACH * n]);
    let radii = vec4<i32>(places[HEAD + EACH * n + 1u]);
    let centre = p * 64i + 32i;
    let before = edges.xy * 64i - centre;
    let past = centre - edges.zw * 64i;
    var r = radii.x;
    var d = before + r;
    if (min(d.x, d.y) <= 0i) {
        r = radii.y;
        d = vec2<i32>(past.x, before.y) + r;
    }
    if (min(d.x, d.y) <= 0i) {
        r = radii.z;
        d = past + r;
    }
    if (min(d.x, d.y) <= 0i) {
        r = radii.w;
        d = vec2<i32>(before.x, past.y) + r;
    }
    if (min(d.x, d.y) <= 0i) {
        return 255u;
    }
    if (r < i32(SMALL) - 64i) {
        return quantise(corner_small(r, r, d.x, d.y) * 64u);
    }
    return quantise(corner_large(r, d) * 64u);
}

// `corner_small` for a radius it does not take, up to the 2^22 of the widest a
// record has room for: the squares are past 32 bits, their differences not.
//
// A float is enough to find the pixels about as near to the arc as one pixel.
// For those `rest`, the square of the distance less that of `r - 32`, is below
// 2^30 either way, so it is right although its parts have wrapped.
fn corner_large(r: i32, d: vec2<i32>) -> u32 {
    let from_arc = length(vec2<f32>(d)) - f32(r);
    if (from_arc >= 64.0) {
        return 0u;
    }
    if (from_arc <= -64.0) {
        return WHOLE;
    }
    let inner = r - 32i;
    let u = vec2<u32>(d);
    let rest = i32(u.x * u.x + u.y * u.y - u32(inner) * u32(inner));
    // The distance is `r + 32` or more, then below `r - 31`.
    if (rest >= 128i * r) {
        return 0u;
    }
    if (rest <= 2i * inner) {
        return WHOLE;
    }
    // Rounded down it is `inner + root`: `(inner + root)^2` is the largest
    // square within that of the distance.
    var root = 0i;
    for (var bit = 32i; bit > 0i; bit = bit >> 1u) {
        let next = root + bit;
        if (next * (2i * inner + next) <= rest) {
            root = next;
        }
    }
    return u32(64i - root);
}
