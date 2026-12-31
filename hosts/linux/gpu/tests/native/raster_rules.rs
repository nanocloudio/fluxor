//! The rasteriser's pixel rules on the device, against the same rules
//! compiled for this processor.
//!
//! `crates/fluxor-sdk/src/video/raster/rules.rs` is the one source of what a
//! drawn pixel becomes. A processor runs it compiled; `fluxor_tools::
//! shader_rules` makes the text a GPU runs of it. Every public rule is asked
//! here for the same answers both ways, over cases drawn at the edges the
//! rules turn on: no coverage and all of it, a pixel on an arc, a border's
//! corner, a position either side of a picture's end, a pixel that spans a
//! whole number of texels. No difference is allowed, on any adapter.

use super::scenes::Draws;
use super::*;
use fluxor_abi::contracts::video_draw::{Radii, Rect, AREA_SAMPLES_MAX};
use fluxor_sdk::video::raster::rules::{self, Ring, Shape};
use std::collections::BTreeSet;

/// Cases of each kernel, and the words of one and of its answers.
const CASES: usize = 1 << 14;
const GIVEN: usize = 32;
const ANSWERS: usize = 8;

const SOURCE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../crates/fluxor-sdk/src/video/raster/rules.rs"
));

/// Four channels in a word.
fn packed(v: [u32; 4]) -> u32 {
    v[0] | v[1] << 8 | v[2] << 16 | v[3] << 24
}

/// Run `body`, which sets `a` from the words `g`, over `given`.
fn answers(p: &mut Provider, ids: &mut Ids, body: &str, given: &[[u32; GIVEN]]) -> Vec<u32> {
    let rules = shader_rules::translate("rules.rs", SOURCE).unwrap_or_else(|e| panic!("{e}"));
    let shader = format!(
        "{rules}
struct Given {{ w: array<u32, {GIVEN}> }}
struct Answers {{ w: array<u32, {ANSWERS}> }}
@group(0) @binding(0) var<storage, read> given: array<Given>;
@group(0) @binding(1) var<storage, read_write> answers: array<Answers>;
fn unpacked(w: u32) -> vec4<u32> {{
    return vec4<u32>(w & 255u, (w >> 8u) & 255u, (w >> 16u) & 255u, w >> 24u);
}}
fn packed(v: vec4<u32>) -> u32 {{
    return v.x | (v.y << 8u) | (v.z << 16u) | (v.w << 24u);
}}
fn shape(g: array<u32, {GIVEN}>, at: u32) -> Shape {{
    var w = g;
    var radii: array<vec2<i32>, 4>;
    var rounded = false;
    for (var c = 0u; c < 4u; c += 1u) {{
        radii[c] = vec2<i32>(i32(w[at + 4u + 2u * c]), i32(w[at + 5u + 2u * c]));
        rounded = rounded || any(radii[c] != vec2<i32>(0i, 0i));
    }}
    return Shape(i32(w[at]), i32(w[at + 1u]), i32(w[at + 2u]), i32(w[at + 3u]), radii, rounded, true);
}}
@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) id: vec3<u32>) {{
    if (id.x >= arrayLength(&given)) {{ return; }}
    let g = given[id.x].w;
    var a: array<u32, {ANSWERS}>;
{body}
    answers[id.x].w = a;
}}
"
    );
    let (sent, came) = (given.len() * GIVEN * 4, given.len() * ANSWERS * 4);
    let align = p.inner.limits().min_align;
    let pipe = compute_of(
        p,
        ids.next(),
        &shader,
        &[
            binding(0, BIND_STORAGE, BIND_ACCESS_READ, 64, align),
            binding(1, BIND_STORAGE, BIND_ACCESS_WRITE, 64, align),
        ],
    );
    let src = buffer(p, ids.next(), sent as u64, USAGE_STORAGE | USAGE_COPY_DST);
    let dst = buffer(
        p,
        ids.next(),
        came as u64,
        USAGE_STORAGE | USAGE_CANDIDATE | USAGE_MAP_READ | USAGE_COPY_SRC,
    );
    let src_view = view(
        p,
        ids.next(),
        src,
        sent as u64,
        USAGE_STORAGE | USAGE_COPY_DST,
        RIGHT_READ | RIGHT_WRITE | RIGHT_BIND,
    );
    let dst_view = view(
        p,
        ids.next(),
        dst,
        came as u64,
        USAGE_STORAGE,
        RIGHT_WRITE | RIGHT_BIND,
    );
    // A request each, and its fence released before the next.
    let mut rec = vec![0u8; 8192];
    for (i, some) in given.chunks(4096 / (4 * GIVEN)).enumerate() {
        let bytes: Vec<u8> = some
            .iter()
            .flatten()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let corr = ids.next();
        let n = req_upload(&mut rec, corr, src_view, 4096 * i as u64, &bytes).unwrap();
        p.send(&rec[..n]);
        assert_ok(&p.drain(), corr, "upload");
        p.release_settled(ids.next());
    }
    let mut items = [0u8; 128];
    let groups = (given.len() as u32).div_ceil(64);
    let n = item_dispatch(
        &mut items,
        pipe,
        &[(0, src_view), (1, dst_view)],
        [groups, 1, 1],
    )
    .unwrap();
    submit(p, ids.next(), QUEUE_COMPUTE, &[], &items[..n]);
    let read = map_view(p, ids.next(), dst, came as u64);
    words(&read_all(p, ids.next(), read, came))
}

/// Ask the device and `here` for the same answers.
fn same(
    p: &mut Provider,
    ids: &mut Ids,
    what: [&str; ANSWERS],
    body: &str,
    given: &[[u32; GIVEN]],
    here: impl Fn(&[u32; GIVEN]) -> [u32; ANSWERS],
) {
    let got = answers(p, ids, body, given);
    let mut turned: [BTreeSet<u32>; ANSWERS] = Default::default();
    for (g, got) in given.iter().zip(got.chunks_exact(ANSWERS)) {
        let want = here(g);
        for (i, name) in what.iter().enumerate() {
            assert_eq!(
                got[i], want[i],
                "{name}: the device gives {:#x}, the processor {:#x}, for {g:?}",
                got[i], want[i]
            );
            turned[i].insert(want[i]);
        }
    }
    // The cases reach more than one answer of each rule.
    for (name, seen) in what.iter().zip(&turned) {
        assert!(name.is_empty() || seen.len() > 1, "{name}: one answer only");
    }
}

fn words_of<const N: usize>(v: [i32; N]) -> [u32; N] {
    v.map(|v| v as u32)
}

fn case(parts: &[&[u32]]) -> [u32; GIVEN] {
    let mut g = [0u32; GIVEN];
    let mut at = 0;
    for p in parts {
        g[at..at + p.len()].copy_from_slice(p);
        at += p.len();
    }
    g
}

/// A shape's words: its edges and its radii.
fn shape_words(s: &Shape) -> [u32; 12] {
    let r = s.radii;
    words_of([
        s.x0, s.y0, s.x1, s.y1, r[0][0], r[0][1], r[1][0], r[1][1], r[2][0], r[2][1], r[3][0],
        r[3][1],
    ])
}

/// The shape [`shape_words`] says, near the origin.
fn shape_of(w: &[u32]) -> Shape {
    let i = |k: usize| w[k] as i32;
    Shape::rounded(
        &Rect {
            x: i(0),
            y: i(1),
            w: i(2) - i(0),
            h: i(3) - i(1),
        },
        &Radii([[i(4), i(5)], [i(6), i(7)], [i(8), i(9)], [i(10), i(11)]]),
        0,
        0,
    )
}

fn four(w: &[u32]) -> [u32; 4] {
    [w[0], w[1], w[2], w[3]]
}

#[test]
fn the_translated_rules_give_the_compiled_rules_answers() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let p = &mut p;
    let (mut ids, mut d) = (Ids(100), Draws(0x9E37_79B9_7F4A_7C15));

    // Blends: a pixel, two colours and their alphas, a sample and a share.
    let given: Vec<_> = (0..CASES)
        .map(|_| {
            let a1 = d.level();
            let a2 = d.level().min(255 - a1);
            let (px, held) = (d.pixel(), d.sample());
            case(&[&px, &held, &d.pixel(), &d.pixel(), &d.sample(), &[a1, a2]])
        })
        .collect();
    same(
        p,
        &mut ids,
        [
            "solid",
            "solid_premultiplied",
            "solid_pair",
            "solid_pair_premultiplied",
            "sampled, scaled",
            "pair, scaled",
            "cleared",
            "premultiplied",
        ],
        "
    let px = vec4<u32>(g[0], g[1], g[2], g[3]);
    let held = vec4<u32>(g[4], g[5], g[6], g[7]);
    let c1 = vec4<u32>(g[8], g[9], g[10], g[11]);
    let c2 = vec4<u32>(g[12], g[13], g[14], g[15]);
    let s = vec4<u32>(g[16], g[17], g[18], g[19]);
    a[0] = packed(solid(px, c1, g[20]));
    a[1] = packed(solid_premultiplied(held, c1, g[20]));
    a[2] = packed(solid_pair(px, c1, g[20], c2, g[21]));
    a[3] = packed(solid_pair_premultiplied(held, c1, g[20], c2, g[21]));
    a[4] = packed(sampled(held, scaled(s, g[20])));
    a[5] = packed(pair(scaled(s, g[20]), scaled(held, g[21])));
    a[6] = packed(cleared(held, g[20]));
    a[7] = packed(premultiplied(px));
",
        &given,
        |g| {
            let (px, held) = (four(&g[0..]), four(&g[4..]));
            let (c1, c2, s) = (four(&g[8..]), four(&g[12..]), four(&g[16..]));
            let (a1, a2) = (g[20], g[21]);
            [
                rules::solid(px, c1, a1),
                rules::solid_premultiplied(held, c1, a1),
                rules::solid_pair(px, c1, a1, c2, a2),
                rules::solid_pair_premultiplied(held, c1, a1, c2, a2),
                rules::sampled(held, rules::scaled(s, a1)),
                rules::pair(rules::scaled(s, a1), rules::scaled(held, a2)),
                rules::cleared(held, a1),
                rules::premultiplied(px),
            ]
            .map(packed)
        },
    );

    // A channel divided by its alpha: every two bytes, eight of them a case.
    let every: Vec<[u32; 2]> = (0..=255)
        .flat_map(|a| (0..=255).map(move |p| [p, a]))
        .collect();
    let given: Vec<_> = (every.chunks_exact(ANSWERS))
        .map(|some| case(&[some.as_flattened()]))
        .collect();
    same(
        p,
        &mut ids,
        ["unpremultiplied"; ANSWERS],
        "
    a[0] = unpremultiplied(g[0], g[1]);
    a[1] = unpremultiplied(g[2], g[3]);
    a[2] = unpremultiplied(g[4], g[5]);
    a[3] = unpremultiplied(g[6], g[7]);
    a[4] = unpremultiplied(g[8], g[9]);
    a[5] = unpremultiplied(g[10], g[11]);
    a[6] = unpremultiplied(g[12], g[13]);
    a[7] = unpremultiplied(g[14], g[15]);
",
        &given,
        |g| std::array::from_fn(|i| rules::unpremultiplied(g[2 * i], g[2 * i + 1])),
    );

    // Shapes: a pixel by each corner, whose arc passes through many of them,
    // and pixels anywhere in the box around it.
    let given: Vec<_> = (0..CASES)
        .map(|i| {
            let (w, h) = (d.within(1, 9000), d.within(1, 9000));
            let mut r = || [d.within(0, 4500), d.within(0, 4500)];
            let radii = match i % 3 {
                0 => [[0, 0]; 4],
                1 => [r(); 4],
                _ => [r(), r(), r(), r()],
            };
            let (x, y) = (d.within(-600, 9000), d.within(-600, 9000));
            let s = Shape::rounded(&Rect { x, y, w, h }, &Radii(radii), 0, 0);
            let corner = i / 3 % 4;
            let [rx, ry] = s.radii[corner];
            // Along the arc at an angle, or anywhere.
            let t = f64::from(d.next()) / f64::from(u32::MAX) * std::f64::consts::FRAC_PI_2;
            let (ax, ay) = (
                (f64::from(rx) * (1.0 - t.cos())) as i32 + d.within(-64, 64),
                (f64::from(ry) * (1.0 - t.sin())) as i32 + d.within(-64, 64),
            );
            let (fx, fy) = match corner {
                _ if i % 5 == 0 => (
                    d.within(s.x0 - 99, s.x1 + 99),
                    d.within(s.y0 - 99, s.y1 + 99),
                ),
                0 => (s.x0 + ax, s.y0 + ay),
                1 => (s.x1 - ax, s.y0 + ay),
                2 => (s.x1 - ax, s.y1 - ay),
                _ => (s.x0 + ax, s.y1 - ay),
            };
            let at = words_of([(fx >> 6).max(0), (fy >> 6).max(0)]);
            let arc = words_of([rx, ry, rx - ax, ry - ay]);
            case(&[&shape_words(&s), &at, &arc, &[d.next() % 4097]])
        })
        .collect();
    same(
        p,
        &mut ids,
        ["coverage", "corner_small", "quantise", "", "", "", "", ""],
        "
    a[0] = coverage(shape(g, 0u), i32(g[12]), i32(g[13]));
    a[1] = corner_small(i32(g[14]), i32(g[15]), i32(g[16]), i32(g[17]));
    a[2] = quantise(g[18]);
",
        &given,
        |g| {
            let i = |k: usize| g[k] as i32;
            let s = shape_of(&g[..12]);
            assert!(shape_words(&s) == g[..12], "a shape is what its words say");
            [
                rules::coverage(&s, i(12), i(13)),
                rules::corner_small(i(14), i(15), i(16), i(17)),
                rules::quantise(g[18]),
                0,
                0,
                0,
                0,
                0,
            ]
        },
    );

    // Borders: a pixel anywhere on the ring, half of them by a corner.
    let given: Vec<_> = (0..CASES)
        .map(|i| {
            let (x, y) = (d.within(-300, 6000), d.within(-300, 6000));
            let (w, h) = (d.within(100, 9000), d.within(100, 9000));
            let widths: [i32; 4] =
                std::array::from_fn(|_| d.within(0, 500) * (d.within(0, 9) != 0) as i32);
            let corners: [u32; 4] = std::array::from_fn(|_| [0, 1, 2, 4, 8][d.next() as usize % 5]);
            let mut along = |lo: i32, size: i32| match i % 4 {
                0 => lo + d.within(-64, 600),
                1 => lo + size - d.within(-64, 600),
                _ => d.within(lo, lo + size),
            };
            let at = [along(x, w), along(y, h)].map(|v| (v >> 6).max(0) as u32);
            case(&[
                &words_of([x, y, x + w, y + h]),
                &words_of(widths),
                &corners,
                &[d.next() % 16],
                &at,
                &[d.level()],
            ])
        })
        .collect();
    let ring_of = |g: &[u32; GIVEN]| {
        let i = |k: usize| g[k] as i32;
        let outer = Shape::edges(
            i64::from(i(0)),
            i64::from(i(1)),
            i64::from(i(2)),
            i64::from(i(3)),
        );
        let widths = [i(4), i(5), i(6), i(7)];
        Ring {
            outer,
            inner: outer.inset(&widths),
            widths,
            corners: four(&g[8..]),
            same: g[12],
        }
    };
    // The inner box is worked out once an item, by the processor.
    let given: Vec<_> = given
        .into_iter()
        .map(|mut g| {
            let s = ring_of(&g).inner;
            g[16..20].copy_from_slice(&words_of([s.x0, s.y0, s.x1, s.y1]));
            g
        })
        .collect();
    same(
        p,
        &mut ids,
        [
            "owner: horizontal",
            "owner: vertical",
            "owner: share",
            "shares: first",
            "shares: its coverage",
            "shares: second",
            "shares: its coverage",
            "shares: joined",
        ],
        "
    var none: array<vec2<i32>, 4>;
    let ring = Ring(
        Shape(i32(g[0]), i32(g[1]), i32(g[2]), i32(g[3]), none, false, true),
        Shape(i32(g[16]), i32(g[17]), i32(g[18]), i32(g[19]), none, false, true),
        vec4<i32>(i32(g[4]), i32(g[5]), i32(g[6]), i32(g[7])),
        vec4<u32>(g[8], g[9], g[10], g[11]),
        g[12],
    );
    let o = owner(ring, i32(g[13]), i32(g[14]));
    let s = shares(ring, o, g[15]);
    a = array<u32, 8>(o.h, o.v, o.share, s.first, s.c1, s.second, s.c2, u32(s.joined));
",
        &given,
        |g| {
            let ring = ring_of(g);
            let o = rules::owner(&ring, g[13] as i32, g[14] as i32);
            let s = rules::shares(&ring, o, g[15]);
            [
                o.h,
                o.v,
                o.share,
                s.first,
                s.c1,
                s.second,
                s.c2,
                u32::from(s.joined),
            ]
        },
    );

    // Pictures: positions either side of both ends, and four texels mixed.
    let given: Vec<_> = (0..CASES)
        .map(|i| {
            let extent = d.within(1, 4096);
            let s = match i % 4 {
                0 => d.within(-600, 600),
                1 => extent * 256 + d.within(-600, 600),
                2 => d.within(-(1 << 30), 1 << 30),
                _ => d.within(0, extent * 256),
            };
            let (h, v) = (d.within(0, 512), d.within(0, 512));
            let (ex, ey) = (d.within(-32_767, 32_767), d.within(-32_767, 32_767));
            case(&[
                &words_of([s, extent, i as i32 & 1]),
                &[packed(d.sample()), packed(d.sample())],
                &[packed(d.sample()), packed(d.sample())],
                &[d.level(), d.level(), d.next() % 65_536, d.next() % 65_026],
                &words_of([h, v, ex, ey]),
            ])
        })
        .collect();
    let unpacked = |w: u32| [w & 255, w >> 8 & 255, w >> 16 & 255, w >> 24];
    same(
        p,
        &mut ids,
        [
            "taps: first",
            "taps: second",
            "taps: weight",
            "bilinear",
            "rgb565",
            "div255",
            "join_small",
            "",
        ],
        "
    let t = taps(i32(g[0]), i32(g[1]), g[2] != 0u);
    a[0] = u32(t.first);
    a[1] = u32(t.second);
    a[2] = t.weight;
    a[3] = packed(bilinear(unpacked(g[3]), unpacked(g[4]), unpacked(g[5]), unpacked(g[6]), g[7], g[8]));
    a[4] = packed(rgb565(g[9]));
    a[5] = div255(g[10]);
    a[6] = join_small(i32(g[11]), i32(g[12]), i32(g[13]), i32(g[14]));
",
        &given,
        |g| {
            let i = |k: usize| g[k] as i32;
            let t = rules::taps(i(0), i(1), g[2] != 0);
            [
                t.first as u32,
                t.second as u32,
                t.weight,
                packed(rules::bilinear(
                    unpacked(g[3]),
                    unpacked(g[4]),
                    unpacked(g[5]),
                    unpacked(g[6]),
                    g[7],
                    g[8],
                )),
                packed(rules::rgb565(g[9])),
                rules::div255(g[10]),
                rules::join_small(i(11), i(12), i(13), i(14)),
                0,
            ]
        },
    );

    // Averages: spans either side of each whole number of texels, of lengths
    // up to the longest, whose sum leaves 32 bits; every sample of every
    // count; sums either side of where their mean turns.
    let most = i32::MAX;
    let given: Vec<_> = (0..CASES)
        .map(|i| {
            let den = match i % 4 {
                0 => [0, 1, most - 1, most][i / 4 % 4],
                1 => d.within(1, 4096) * 64,
                _ => d.within(1, most / 9),
            };
            let num = match i % 3 {
                0 => [0, 1, 65_535 * 64, most][d.next() as usize % 4],
                1 => d.within(0, most),
                _ => (den.saturating_mul(d.within(0, 9)))
                    .saturating_add(d.within(-1, 1))
                    .max(0),
            };
            // No samples, and each of one to eight.
            let k = i as i32 % 9;
            let sample = (i as i32 / 9).checked_rem(k).unwrap_or(0);
            let n = (d.within(1, 8) * d.within(1, 8)) as u32;
            let sum: [u32; 4] = std::array::from_fn(|_| match d.next() % 4 {
                0 => 255 * n,
                1 => d.next() % (255 * n + 1),
                _ => (d.level() * n + n.div_ceil(2) - d.next() % 2).min(255 * n),
            });
            case(&[&words_of([num, den, sample, k]), &sum, &[n]])
        })
        .collect();
    same(
        p,
        &mut ids,
        [
            "area_samples",
            "area_offset",
            "area_mean",
            "",
            "",
            "",
            "",
            "",
        ],
        "
    a[0] = u32(area_samples(i32(g[0]), i32(g[1])));
    a[1] = u32(area_offset(i32(g[2]), i32(g[3])));
    a[2] = packed(area_mean(vec4<u32>(g[4], g[5], g[6], g[7]), g[8]));
",
        &given,
        |g| {
            let i = |k: usize| g[k] as i32;
            let samples = rules::area_samples(i(0), i(1));
            // The span rounded up, where the sum of the lengths has room.
            let (num, den) = (i64::from(i(0)), i64::from(i(1)));
            let span = (num + den - 1).checked_div(den).unwrap_or(1);
            assert_eq!(
                i64::from(samples),
                span.clamp(1, i64::from(AREA_SAMPLES_MAX)),
                "the samples of {num} fx on {den}"
            );
            [
                samples as u32,
                rules::area_offset(i(2), i(3)) as u32,
                packed(rules::area_mean(four(&g[4..]), g[8])),
                0,
                0,
                0,
                0,
                0,
            ]
        },
    );
}

#[test]
fn every_public_rule_is_asked_on_the_device() {
    let here = include_str!("raster_rules.rs");
    for name in SOURCE
        .lines()
        .filter_map(|l| l.strip_prefix("pub fn ")?.split('(').next())
    {
        assert!(
            here.contains(&format!("rules::{name}(")),
            "`{name}` has no case here"
        );
    }
}
