// Contract: video_draw — the record stream on the `VideoDraw` content type.
//
// Layer: contracts (public, stable).
//
// A draw list: resources (glyph strikes, pixmaps), frames, optional bands,
// a small paint state, and drawing operations, composited in stream order.
// A consumer rasterises it, or retains the last committed frame's records
// and replays them — a few kilobytes of records standing in for a
// framebuffer. The rasteriser itself (`fluxor_sdk::video::raster`) is
// library code; this file is the wire and the rules every consumer refuses
// the same streams by.
//
// CONVENTIONS. Little-endian throughout; fields are read byte-wise, so no
// record needs alignment.
//
//   fx      i32 fixed point, 1/64 device pixel. Device space: origin
//           top-left, x right, y down.
//   rect    [x fx][y fx][w fx][h fx], 16 bytes; w, h >= 0.
//   radii   four corners (top-left, top-right, bottom-right, bottom-left),
//           each [rx fx][ry fx], 32 bytes; every value >= 0.
//   colour  [r][g][b][a], sRGB-encoded, not premultiplied.
//   prect   [x u16][y u16][w u16][h u16], whole device pixels.
//
// EVERY RECORD is a 4-byte header and then `len` payload bytes:
//
//   [0]     kind   u8
//   [1]     flags  u8   zero, FLAG_CURRENT_COLOR (0x01) on a kind that
//                       takes it (see CURRENT COLOUR), or FLAG_PAINT (0x02)
//                       on a kind that takes it (see PAINTS); never both
//   [2..4]  len    u16  payload bytes; a fixed-size kind has exactly its
//                       stated len
//
// STREAM CONTROL
//
//   0x01 STREAM  len 18  [width u16][height u16][band_rows u16]
//                        [max_depth u8][0 u8][max_resources u16]
//                        [resource_bytes u32][generation u32]
//   0x02 END     len 0
//
// STREAM opens a stream: the surface extent, the band height (0 =
// unbanded), the deepest SAVE nesting, the resource limits, and the
// producer's session `generation`, which advances whenever the producer
// restarts. A consumer refuses a STREAM that exceeds its own limits. A
// STREAM after frames starts a new stream: all resources and state are
// released first. END closes the stream.
//
// RESOURCES
//
//   0x10 RES_DEF   [id u16][kind u8][format u8][total_len u32][digest 32]
//                  [kind header]
//   0x11 RES_DATA  [id u16][offset u32][bytes...], at least one byte
//   0x12 RES_DROP  len 2   [id u16]
//   0x13 RES_REF   len 40  [id u16][kind u8][format u8][selector u32]
//                          [digest 32]
//
//   kind 1 GLYPH_STRIKE  format: a `glyph_pack` FORMAT_* byte other than
//          GLYPH_PICTURE, which has no strikes. No kind header (RES_DEF len 40). Data: one strike, byte for byte as
//          `glyph_pack` lays a strike out; it must parse as a
//          `glyph_pack::Strike` covering exactly `total_len` bytes.
//   kind 2 PIXMAP        format: PIXMAP_RGBA8 | PIXMAP_RGB565. Kind header
//          [width u16][height u16] (RES_DEF len 44). Data: rows top to
//          bottom, tightly packed; `total_len` is width × height × bytes
//          per pixel.
//   kind 3 GLYPH_PACK    RES_REF only: a whole glyph pack the consumer
//          holds; `selector` is the ppem of the strike used, or for a pack
//          of format GLYPH_PICTURE any ppem, which its glyphs are drawn at
//          (see COLOUR GLYPHS).
//   kind 4 PATH          format: PATH_FX. No kind header (RES_DEF len 40):
//          the path's header is the first bytes of its data (see PATHS),
//          so a defined and a referenced path read the same way.
//   kind 5 PATH_PACK     RES_REF only: a path pack the consumer holds;
//          `selector` is the 1-based index of the path used (see PATHS).
//          `format` says where the pack body is: PATH_FX (0) a bare path
//          pack; PATH_PACK_PICTURE (1) the `path` section of the PPK1
//          picture pack whose SHA-256 is `digest`; PATH_PACK_GLYPHS (2) the
//          `path` section of the `pict` section of the GPK1 glyph pack of
//          format `picture` whose SHA-256 is `digest`. So a glyph's outline
//          is a path a producer strokes, clips to or lays text along; it
//          maps glyph to path index through `cglf` when it reads the pack
//          at build. Bytes that are not such a pack are ResourceUnusable.
//   kind 6 PICTURE_PACK  RES_REF only, format PICTURE_PPK1, `selector` 0: a
//          whole `picture_pack` the consumer holds (see PICTURES).
//
// A defined resource is filled by RES_DATA chunks at explicit offsets and
// becomes usable only when all `total_len` bytes have arrived and their
// SHA-256 equals `digest`. RES_REF names bytes the consumer already holds
// in place, found by `digest`; one it cannot resolve is a fault. A RES_REF
// names a GLYPH_STRIKE, a PATH or a PICTURE_PACK (`selector` 0), a
// GLYPH_PACK or a PATH_PACK; a pixmap has no place for its extent in the
// record and is always defined. A path, defined or referenced, becomes
// usable only when it is also a valid path within the consumer's
// `path_commands` and `path_edges` (see PATHS); a picture pack only when
// every path and layer in it is (see PICTURES). `id` is below
// the stream's `max_resources`; the sum of live `total_len` of defined
// resources stays within `resource_bytes` (a referenced resource costs
// nothing against it); redefining a live id is a fault. RES_DROP takes
// effect at the next COMMIT of a frame that does not name the resource,
// and its bytes count until then: a consumer replaying a retained frame
// keeps what that frame draws with. A glyph's id in a run is its index in
// the strike's entry table, not the font's glyph id, so lookup is a bounds
// check.
//
// FRAMES AND BANDS
//
//   0x20 FRAME   len 16  [generation u32][revision u32][damage prect]
//   0x21 BAND    len 4   [y u16][rows u16]
//   0x22 COMMIT  len 4   [revision u32]
//
// FRAME's `generation` equals the stream's; `revision` increases strictly
// within a stream; `damage` is the region the frame repaints, non-empty
// and inside the surface. COMMIT's `revision` matches its FRAME. Before a
// frame's (or a band's) first operation, damage pixels hold their previous
// content on a consumer that retains pixels, and opaque black on one that
// does not. On one whose display shows the raster inputs itself, under the
// drawn picture (`video_placement`), they are transparent, and a SURFACE
// clears its box instead of painting it. There every frame carries every
// SURFACE of the picture, those outside its damage too: the inputs shown
// are the ones it names.
//
// A stream with `band_rows > 0` is banded: inside a frame every paint-state
// and drawing record sits in a BAND; bands cover only damage rows, in
// strictly increasing `y`, without overlap, each no taller than
// `band_rows`; at every BAND the paint state resets and the producer
// re-emits what the band needs. Unbanded, operations follow FRAME and the
// state resets there.
//
// PAINT STATE
//
//   0x30 SAVE        len 0
//   0x31 RESTORE     len 0
//   0x32 CLIP_RECT   len 16  [rect]
//   0x33 CLIP_RRECT  len 48  [rect][radii]
//   0x34 TRANSLATE   len 8   [dx fx][dy fx]
//   0x35 CURRENT_COLOR len 4 [colour]
//   0x36 TRANSFORM   len 24  [transform]
//   0x37 ALPHA       len 4   [alpha u8][0 u8][0 u16]
//   0x38 PAINT       len 60 + 12n  [kind u8][extend u8][flags u8][stops u8]
//                            [transform][geometry 32] then n × [offset i32]
//                            [kind u8][0 u8][index u16][colour]
//   0x39 PALETTE     len 4   [index u16][0 u16]
//   0x3A CLIP_PATH   len 28  [path u16][rule u8][0 u8][transform]
//   0x3B LAYER_BEGIN len 20  [bounds rect][alpha u8][blend u8][kind u8][0 u8]
//   0x3C LAYER_END   len 0
//   0x3D FILTER      len 4 + …  [count u8][0 u8][0 u16] then the primitives
//                            (see FILTERS)
//
// The state is a matrix M (initially the identity; see MATRIX), a current
// colour (initially opaque black), an alpha (initially 255), a paint
// (initially none), a palette index (initially 0) and a clip: one
// rectangle (initially the damage region, intersected with the band in a
// banded stream; each CLIP_RECT intersects it exactly), an ordered list of
// rounded rectangles (each CLIP_RRECT appends one; at most `max_depth`
// live) and an ordered list of clip paths (each CLIP_PATH appends one; at
// most the consumer's `clip_paths` live). Clips take their shape in
// current coordinates; TRANSLATE and TRANSFORM compose onto M;
// CURRENT_COLOR, ALPHA, PAINT and PALETTE set their part; SAVE pushes the
// whole state and RESTORE pops it; FRAME and BAND reset all of it. Every
// fx sum is computed in i64 and is a fault if it leaves i32.
//
// MATRIX. TRANSFORM R sets M ← M·R (post-multiplied: a point maps as
// M(R(p))). TRANSLATE (dx, dy) is TRANSFORM with the identity linear part
// and (dx, dy), so under a matrix it is mapped through M's linear part,
// and a translation-only TRANSFORM gives the bytes TRANSLATE gives. The
// state's translation is M's (tx, ty). For S and R, M = S·R in i64:
//
//   a  = (S.a R.a + S.c R.b + 2^15) >> 16    c  = (S.a R.c + S.c R.d + 2^15) >> 16
//   b  = (S.b R.a + S.d R.b + 2^15) >> 16    d  = (S.b R.c + S.d R.d + 2^15) >> 16
//   tx = ((S.a R.tx + S.c R.ty + 2^15) >> 16) + S.tx
//   ty = ((S.b R.tx + S.d R.ty + 2^15) >> 16) + S.ty
//
// (arithmetic shifts; `compose`). The result's linear entries lie within
// ±MATRIX_MAX (BadGeometry) and its translation within ±PLACE_MAX when the
// linear part is not the identity, within i32 when it is (FxOverflow).
// Every record transform (FILL_PATH, STROKE_PATH, STROKE_PATH_DASHED,
// CLIP_PATH, a picture's computed transform, a PAINT's own) is composed
// onto M the same way before use, and the composed result is held to
// MATRIX_MAX and PLACE_MAX; points go through it by the PATHS placing rule.
// "Non-translation matrix" below means M's linear part is not the identity
// (a = d = MATRIX_ONE, b = c = 0); a scale-only matrix counts. Under a
// translation-only M every operation draws as it always has, byte for
// byte. Under a non-translation M:
//
//   FILL_RECT            the four corners through M, filled as a four-point
//                        path (non-zero, FILL_PATH coverage); needs
//                        `transform`
//   CLIP_RECT            the same four-point path as a clip path: needs
//                        `clip_path`, takes a clip-path slot
//   FILL_PATH, STROKE_PATH, STROKE_PATH_DASHED, CLIP_PATH, PICTURE,
//   picture GLYPHS       through M (the pen is already elliptical under a
//                        non-uniform scale); PICTURE's `dst` clip becomes a
//                        clip path and needs `clip_path` and a slot
//   PIXMAP, SURFACE      the pixels of `dst`'s corners through M as a
//                        non-zero path, each sampled through the inverse of
//                        M; needs `transform`
//   LAYER_BEGIN          bounds through M, rounded out
//   SHADOW_RRECT         each pixel's centre through the inverse of M,
//                        where the shadow's coverage is read: the blur is
//                        in current coordinates, as a CSS box-shadow
//                        under a transform; needs `transform`
//   FILL_RRECT, BORDER, CLIP_RRECT, FILL_ARC_BAND, a1/a8/rgba8 GLYPHS
//                        fault UnderTransform: the corner and join coverage
//                        functions are axis-aligned and bitmap glyphs are
//                        pixel grids; a producer lowers a rounded rectangle
//                        or an arc band to a path, a border to fills and
//                        strokes, and places bitmap text unrotated
//
// A rectangle (or LAYER_BEGIN bounds) whose corners go through M as path
// points is held to the path rule: each corner lies within ±PATH_COORD_MAX
// (FxOverflow otherwise).
//
// GROUPS AND MASKS. LAYER_BEGIN opens a group: `bounds` is in current
// coordinates; its four corners go through M as path points, and their
// device box rounded out to whole pixels (floor(min / 64), ceil(max / 64)),
// intersected with the clip rectangle and the band, is the group's extent:
// the pixels its buffer holds and the only pixels its content can paint. A
// `bounds` with w or h 0, or an empty extent, opens a group that paints
// nothing (not a fault; its records are still validated). `kind` is
// LAYER_GROUP (0, needs `layer`), LAYER_MASK_ALPHA (1) or
// LAYER_MASK_LUMINANCE (2) (need `mask`) or LAYER_FILTER (3, needs
// `filter`; see FILTERS); values 4 and above are BadValue; `blend` is 0 (Reserved
// otherwise) until a `blend_modes` fact exists. LAYER_BEGIN pushes the
// whole state as SAVE does (it costs one `max_depth` level) and marks the
// stack level; inside, the clip is the group's extent alone (one exact
// rectangle of whole pixels), ALPHA is 255, and the matrix, current
// colour, paint and palette carry on. The outer rounded clips and clip
// paths apply to nothing inside but keep their slots, so the counts
// against `max_depth` and `clip_paths` continue. The clip and ALPHA in
// effect at LAYER_BEGIN are applied once, at the composite, never to the
// content. The group's target is a premultiplied RGBA buffer cleared to
// transparent; LAYER_END pops to the marked level and composites a kind-0
// group with coverage div255(div255(alpha × alpha_at_begin) ×
// clip_at_begin), or reduces a mask group to one byte a pixel (kind 1 the
// alpha; kind 2 (54 r + 183 g + 19 b + 128) >> 8 of the premultiplied
// channels). Groups nest up to the consumer's `layer_depth` (LayerDepth),
// counted apart from `max_depth`. RESTORE at the marked level inside a
// group, LAYER_END with the stack above the marked level or with no group
// open (LayerUnbalanced), and a BAND, COMMIT or END with a group open
// (LayerOpen) are faults: a banded stream keeps every group inside one
// band. A mask group is followed immediately by LAYER_BEGIN of kind 0 at
// the same level; any other record between is a fault (MaskUnused). That
// group's composite is multiplied by the mask, and the mask is released at
// its LAYER_END; at most `mask_depth` masks live at once (MaskDepth).
//
// ALPHA sets the state's alpha, which multiplies every drawing operation's
// alpha: single-operation opacity with no buffer. At a pixel with shape
// coverage cov, a1 = the record's colour alpha (under FLAG_PAINT the
// record's alpha byte; a sampled texel's alpha for PIXMAP, SURFACE and
// rgba8 glyphs), a2 = div255(a1 × paint alpha) under FLAG_PAINT, a3 =
// div255(a2 × state alpha), a' = div255(a3 × cov).
//
// PAINTS. PAINT sets the state's paint (none at FRAME and every BAND;
// saved and restored); a record flagged FLAG_PAINT (0x02) takes it; a
// flagged record with no paint in the state is a fault (NoPaint). `kind`
// is PAINT_LINEAR (0), PAINT_RADIAL (1), PAINT_SWEEP (2) or PAINT_PATTERN
// (3), needing `gradient_linear`, `gradient_radial`, `gradient_sweep` or
// `pattern`; `extend` is EXTEND_PAD (0), EXTEND_REPEAT (1) or
// EXTEND_REFLECT (2); `flags` bit 0 (PAINT_PREMULTIPLIED) interpolates the
// stops premultiplied, clear straight, other bits Reserved; `stops` is
// 1..=`gradient_stops` for a gradient (BadStops past the consumer's fact)
// and 0 for a pattern (BadStops otherwise); `transform` is the paint's own
// P, from paint space to the operation's geometry space. `geometry`, 32
// bytes, unused bytes zero (Reserved):
//
//   linear   [x0 fx][y0 fx][x1 fx][y1 fx][0 × 16]: the line from p0 to p1
//   radial   [cx0 fx][cy0 fx][r0 fx][cx1 fx][cy1 fx][r1 fx][0 × 8]:
//            two-point conical from circle 0 to circle 1
//   sweep    [cx fx][cy fx][start i32][end i32][0 × 16]: angles in
//            1/65,536 turn from +x toward +y (clockwise on the screen); may
//            exceed a turn
//   pattern  [res u16][filter u8][0 u8][tile prect][0 × 20]: `tile` of
//            pixmap `res` (a usable PIXMAP, `tile` inside it with w, h >= 1,
//            named for the frame as a PIXMAP record names it), one texel
//            per paint-space pixel, the tile's top-left at the paint-space
//            origin; `filter` as PIXMAP
//
// Coordinates and radii lie within ±PATH_COORD_MAX, radii >= 0
// (BadGeometry). Stops: `offset` is 16.16, signed, non-decreasing in
// record order (BadStops); `kind` is STOP_RGBA (0, `colour`), STOP_CURRENT
// (1, the current colour with `colour.a`; rgb zero) or STOP_PALETTE (2,
// entry `index` of the selected palette with `colour.a`; rgb zero): a
// palette stop in a stream PAINT is a fault (BadStops), since the stream
// has no palette table — the kind exists for a picture pack's `grad`
// section, which shares this layout. `index` is zero for kinds 0 and 1
// (Reserved). A current-colour stop resolves at each drawing record that
// takes the paint. Paint space is the operation's geometry space: path
// coordinates for FILL_PATH, STROKE_PATH, STROKE_PATH_DASHED and a
// picture's layers; current coordinates for FILL_RECT, FILL_RRECT, BORDER,
// FILL_ARC_BAND and GLYPHS (one gradient across a run). A paint-space point reaches the
// device through M · T_record · P (T_record the record's transform, the
// identity for the rect kinds and GLYPHS), composed at the drawing record
// that takes the paint and held to the bounds (BadGeometry, FxOverflow);
// a singular chain paints nothing (not a fault). A consumer admitting
// `pattern` admits `pixmap`.
//
// FLAG_PAINT is taken by FILL_RECT, FILL_RRECT, BORDER, GLYPHS,
// FILL_ARC_BAND, FILL_PATH, STROKE_PATH and STROKE_PATH_DASHED (BadFlags
// elsewhere, and together
// with FLAG_CURRENT_COLOR). The record paints with the state's paint in
// place of its colour: the colour field's rgb bytes are zero (Reserved)
// and its alpha multiplies the paint. BORDER: all four sides take the
// paint, each side's alpha multiplying. GLYPHS: a1 and a8 glyphs give
// coverage × paint; rgba8 glyphs give their texel alpha as coverage and
// their colour is not read; picture glyphs paint every layer with the
// paint. SHADOW_RRECT and PICTURE do not take the flag.
//
// PALETTE selects the palette (initially 0; saved and restored) that a
// palette paint or stop of a picture pack resolves through, in the `pals`
// section of the pack being drawn (PICTURE, or GLYPHS of a picture glyph
// pack). An index at or past the pack's palettes resolves as palette 0.
// Needs `palette`.
//
// CLIP PATHS. CLIP_PATH appends a clip path to the state: a usable PATH or
// path-pack reference, `rule` as FILL_PATH, its transform composed onto M
// and held to the bounds. RESTORE pops it with the state. At most
// `clip_paths` live (ClipPathOverflow). Each live clip path is rasterised
// once per band into an 8-bit mask with exactly FILL_PATH's coverage, and
// combines into every pixel's coverage after the rounded clips, in push
// order, by div255. Under a non-translation matrix CLIP_RECT is a
// four-point clip path and takes a slot.
//
// CURRENT COLOUR. Flag 0x01 on FILL_RECT, FILL_RRECT, GLYPHS, FILL_ARC_BAND,
// FILL_PATH, STROKE_PATH, STROKE_PATH_DASHED or PICTURE paints in the current colour instead of the
// record's own colour field (on PICTURE, in the layers that take the
// record's colour); on BORDER it replaces all four side colours. The colour
// bytes it replaces are zero. The flag on any other kind is a fault. A
// retained frame changes the colour of every flagged record with one
// record, and an icon resource takes the colour of where it is drawn.
//
// DRAWING
//
//   0x40 FILL_RECT   len 20  [rect][colour]
//   0x41 FILL_RRECT  len 52  [rect][radii][colour]
//   0x42 BORDER      len 80  [rect][radii][widths 4 × fx][colours 4 × 4]
//   0x43 PIXMAP      len 28  [id u16][filter u8][0 u8][src prect][dst rect]
//   0x44 GLYPHS      len 16 + 6n  [res u16][count u16][colour][x fx][y fx]
//                            then n × [glyph u16][dx i16][dy i16]
//   0x45 SURFACE     len 28  [input u8][filter u8][0 u16][src prect]
//                            [dst rect]
//   0x46 PICTURE     len 28  [res u16][0 u16][entry u32][dst rect][colour]
//   0x47 SHADOW_RRECT len 64 [rect][radii][sigma fx][spread fx][colour]
//                            [inset u8][0 u8][0 u16]
//   0x48 reserved TEXT       held for a record annotating a GLYPHS run with
//                            its text for exporters; its payload is not
//                            specified, so the kind is a fault (UnknownKind)
//                            and the op name `text` is admitted in no `ops`
//   0x49 FILL_ARC_BAND len 44 [cx fx][cy fx][inner rx fx][inner ry fx]
//                            [outer rx fx][outer ry fx][from x fx][from y fx]
//                            [to x fx][to y fx][colour]
//   0x4A BORDER_SIDES len 84 [rect][radii][widths 4 × fx][colours 4 × 4]
//                            [corners 4 × u8]
//   0x50 FILL_PATH   len 32  [path u16][rule u8][0 u8][colour][transform]
//   0x51 STROKE_PATH len 40  [path u16][join u8][cap u8][colour][transform]
//                            [width fx][miter_limit u16][0 u16]
//   0x52 STROKE_PATH_DASHED  len 48 + 4n  the STROKE_PATH payload then
//                            [offset fx][count u16][0 u16][length fx × count]
//
//   transform  [a i32][b i32][c i32][d i32][tx fx][ty fx], 24 bytes: the
//              matrix in 16.16 fixed point (MATRIX_ONE is 1.0), SVG's
//              order: x' = a x + c y + tx, y' = b x + d y + ty.
//
// SHADOW_RRECT is a CSS box-shadow: the rounded rectangle `rect`/`radii`
// outset by `spread` (radii grow by `spread`; a negative spread insets and
// shrinks them, clamped at 0), blurred with a Gaussian of standard
// deviation `sigma`, painted in `colour` by the solid rule. `inset` 0
// paints the blurred shape; 1 paints `rect` (with `radii`) minus the
// blurred shape inset by `spread`; other values are BadValue. The coverage
// is the reference `coverage::shadow`, evaluated per pixel with no buffer:
// the rectangle's blur is the Gaussian's product exactly, and the corners'
// cut is integrated over 16 strips of each corner band within 4 sigma
// (within about a level of the exact convolution); 0 beyond 4 sigma of
// the shape's edge. `sigma` is 0..=SHADOW_SIGMA_MAX (256 pixels) and
// `spread` within ±PATH_COORD_MAX (BadGeometry). sigma = spread = inset
// = 0 is byte-identical to FILL_RRECT. Under a non-translation matrix each
// pixel reads `coverage::shadow_at` at its centre mapped through the
// inverse of M (a singular M paints nothing), with the blur
// `max(sigma, SHADOW_AA_SIGMA / sqrt|det M|)` fx (SHADOW_AA_SIGMA is 0.4
// device pixels): a hard edge takes that blur, since one point stands for
// the pixel; `rect` outset by
// `|spread| + 4 sigma` lies within ±PATH_COORD_MAX (FxOverflow). Under a
// translation the shadow is byte-identical to the moved one. Needs
// `shadow`, and `transform` under a matrix.
//
// FILTERS (Amendment D). FILTER carries a filter program and is followed
// immediately by LAYER_BEGIN of kind LAYER_FILTER, which opens a filter
// group; any other record after FILTER, or a LAYER_FILTER without FILTER
// just before it, is FilterUnpaired. A filter group inside a filter group
// is FilterNested. A filter group is a group as kind 0 is, but for these:
// its region is `bounds`' device box rounded out to whole pixels within
// device coordinates 0..=65,535, not cut to the clip rectangle or the
// band, and its content is drawn over the region as though the surface
// reached that far (transparent outside it); at LAYER_END the program
// runs over the region and its last primitive's result is composited as a
// kind-0 group's buffer is, under the clip and ALPHA in effect at
// LAYER_BEGIN.
//
// A program is `count` primitives, 1..=filter::PRIMITIVES_MAX (BadValue),
// the whole payload at most filter::PROGRAM_MAX bytes (BadLen), each
//
//   [op u8][in u8][in2 u8][result u8][space u8][0 u8][len u16]
//   [subregion rect] then `len` parameter bytes (BadLen unless the op's)
//
// A primitive reads `in`, and `in2` for COMPOSITE and BLEND (zero
// otherwise, Reserved): SOURCE_GRAPHIC (0xFE) the group's content,
// SOURCE_ALPHA (0xFF) its alpha alone, or a result slot an earlier
// primitive wrote (BadValue otherwise). It writes slot `result`, below
// filter::RESULTS_MAX (BadValue). Pixels are premultiplied RGBA8 in sRGB;
// `space` 1 (linearRGB) takes each input pixel (and FLOOD's colour) to
// linear light and the output back: unpremultiplied (c × 255 + a / 2) / a
// (0 for a = 0, at most 255), through filter::TO_LINEAR or
// filter::TO_SRGB, premultiplied div255(c × a). 0 (sRGB) leaves them;
// other values are BadValue. A primitive's output is transparent outside
// its subregion (device fx, the matrix not applied, w and h >= 0,
// BadGeometry) rounded out to whole pixels, and outside the region.
// div255(x) is (x + 127) / 255.
//
//   op                  len  parameters
//    0 BLUR               8  [sigma_x fx][sigma_y fx], 0..=filter::SIGMA_MAX
//                            (BadGeometry), device pixels
//    1 OFFSET             8  [dx fx][dy fx] within ±PATH_COORD_MAX
//                            (BadGeometry), moved by (d + 32) >> 6 pixels
//    2 FLOOD              8  [colour][current u8][0 × 3]: the subregion
//                            filled, the current colour at LAYER_BEGIN
//                            under `current` (colour zero, Reserved)
//    3 COLOR_MATRIX      80  [m i32 × 20] 16.16, row by row r g b a, each
//                            row's fifth the offset: on unpremultiplied
//                            channels, (Σ m_ij c_j + m_i4 × 255 + 2^15) >>
//                            16 clamped to 0..=255
//    4 COMPOSITE         20  [operator u8][0 × 3][k1 k2 k3 k4 i32 16.16,
//                            zero unless ARITHMETIC]: `in` OVER, IN, OUT,
//                            ATOP or XOR `in2` by the Porter-Duff rules in
//                            div255, or ARITHMETIC k1 i i2 / 255 + k2 i +
//                            k3 i2 + 255 k4 per premultiplied channel,
//                            rounded, clamped to 0..=255 and colour to
//                            alpha
//    5 MERGE          4 + n  [n u8][0 × 3][input u8 × n], 1..=MERGE_MAX:
//                            each input OVER what the ones before made
//    6 COMPONENT_TRANSFER 1024  a 256-byte table each for r, g, b, a,
//                            applied to the unpremultiplied channels
//    7 MORPHOLOGY         8  [operator u8: ERODE, DILATE][0 × 3][rx u16]
//                            [ry u16] whole pixels <= RADIUS_MAX: each
//                            premultiplied channel's least or greatest over
//                            the (2 rx + 1) × (2 ry + 1) window
//    8 BLEND              4  [mode u8][0 × 3]: `in` blended onto `in2` by
//                            the W3C compositing modes 0..=15 (normal …
//                            luminosity), as the reference `filter::blend`
//    9 TILE               0  `in` (a result slot) repeated across the
//                            subregion from the subregion of the primitive
//                            that wrote it, Euclidean modulo its size
//
// BLUR blurs x then y. On each axis, k = filter::blur_scale(sigma) (the
// least with sigma >> k at most 2 pixels) and s = sigma >> k; the axis is
// cut into cells of 2^k pixels from device 0, each the rounded mean of its
// pixels' channels; each cell becomes Σ w_j v_(c + j) rounded, j over
// -n..=n with n = (3 s + 63) >> 6 and w_j = Φ((64 j + 32) / s) − Φ((64 j −
// 32) / s) in 1/65,536 from `coverage::shadow`'s table, the centre taking
// what the sum falls short of 65,536; and a pixel x takes the cells either
// side of its centre linearly, u = 2x + 1 − 2^k, c = u >> (k + 1), f = u −
// c 2^(k + 1), (v_c (2^(k + 1) − f) + v_(c + 1) f + 2^k) >> (k + 1). Sigma
// 0 leaves the axis. Pixels past what is computed count as transparent.
//
// A program's reach is the sum of its primitives': BLUR filter::blur_reach
// of its larger sigma, OFFSET its larger whole-pixel distance, MORPHOLOGY
// its larger radius, TILE the larger side of the box of its subregion and
// its input's; 0 for the rest. It is at most the consumer's `filter_reach`
// and its result slots at most `filter_results` (FilterLimit). A consumer
// draws a filter group over its band widened by the reach on every side,
// so its pixels are the same in any band; with `filter` admitted, every
// band-sized buffer is the band widened by `filter_reach`. A banded
// stream's producer sends a filter group whole in every band its region,
// widened by its reach, meets. Needs `filter`; a consumer admitting
// `filter` admits `layer`.
//
// FILL_ARC_BAND fills the part of the ring between the inner and the outer
// ellipse about `(cx, cy)` that lies between the ray `from` and the ray
// `to`, turning from `from` toward +y (clockwise on the screen): a dash or
// a dot of a curved border. Radii are 0..=PATH_COORD_MAX (an inner radius
// of 0 leaves no hole), the directions within ±PATH_COORD_MAX and not zero
// (BadGeometry); `to` in the direction of `from` is the whole ring. Its
// coverage is the reference `coverage::ArcBand`, antialiased as a rounded
// corner is: for the pixel centre's offset p from the centre, `o` is
// `corner` of the outer ellipse at |p| and `i` 64 less `corner` of the
// inner one (64 with no hole), the band across the ring max(0, o + i − 64);
// across the rays, s is the centre's distance from the nearer ray (each
// direction made 2^14 long, rounded; the distance from a ray is |u × p| >>
// 14 where u · p > 0 and |p| otherwise), positive inside, and the ramp
// clamp(s + 32, 0, 64) (64 for the whole ring); the coverage is
// (band × ramp × 255 + 2048) >> 12. The whole ring of no hole is
// byte-identical to FILL_RRECT of the outer ellipse's box with its radii:
// a dot at any sub-pixel centre is that FILL_RRECT. Needs `arc_band`.
//
// DASHES. STROKE_PATH_DASHED strokes as STROKE_PATH does, cut into dashes:
// `count` is even and 2..=DASH_MAX (BadValue; a producer doubles an odd SVG
// array); `offset` and every `length` lie within ±PATH_COORD_MAX, lengths
// >= 0 (BadGeometry). All lengths zero strokes solid, byte for byte as
// STROKE_PATH. Lengths are in path units; the pattern restarts at each
// subpath at `offset` into it (modulo the period, Euclidean); each "on"
// dash is stroked as an open subpath with the record's caps, a dash that
// spans a vertex takes the join there, a zero-length dash draws the dot of
// PATHS stroking, and a closed subpath is dashed as the open subpath from
// its first point round to it. Dashes are measured along the path's full
// flattening, so every band cuts the same dashes. The dashes one record
// cuts are bounded by the consumer's `path_edges` (DashLimit), decided at
// admission: `Sequence` answers `Admitted::Dashed { id }`, the consumer
// counts the "on" runs by one measurement walk over the path (stopping at
// `path_edges` + 1) and answers `Sequence::dashed(count)`. Needs `dash`
// and `stroke_path`.
//
// BORDER: widths and colours run top, right, bottom, left; `rect` is the
// border box. BORDER_SIDES is a BORDER whose sides are drawn apart, each
// with its own coverage, with a rule at each corner; corners run top-left,
// top-right, bottom-right, bottom-left (needs `border_sides`). A corner's
// byte is CORNER_SPLIT, CORNER_HORIZONTAL or CORNER_VERTICAL, with
// CORNER_VERTICAL_FIRST or'd onto CORNER_SPLIT alone; any other bit is
// BadValue. Under CORNER_SPLIT the pixels the two sides share are split on
// the line from the outer corner to the inner one as BORDER splits them,
// each side's share rounded to the nearest, and the two are drawn one after
// the other, the horizontal side (top or bottom) first unless
// CORNER_VERTICAL_FIRST: a pixel the line halves keeps a quarter of what is
// under it. Under CORNER_HORIZONTAL every pixel the sides share is the
// horizontal side's whole, under CORNER_VERTICAL the vertical side's. PIXMAP scales `src` of resource `id` into `dst`; `filter` is
// FILTER_NEAREST or FILTER_BILINEAR; `src` has w, h >= 1 and lies inside
// the pixmap; a `dst` with w or h 0 draws nothing. FILTER_AREA (2, PIXMAP
// and SURFACE only, needs `filter_area`) is a downscale filter: a pixel is
// the mean of kx × ky FILTER_BILINEAR samples at the device points, fx,
// `(64 px + o(i, kx), 64 py + o(j, ky))` with `o(i, k) = ((2i + 1) × 64 +
// k) / 2k` (the centre for k = 1), where k along an axis is
// the source texels the pixel's footprint spans along it, rounded up,
// within 1..=AREA_SAMPLES_MAX (a scale-only matrix: `src`'s extent over
// `dst`'s device extent on that axis; any other: the larger of both axes'
// spans of the pixel's image through the inverse, for both). Each channel
// is the sum over the grid, `(sum + n / 2) / n` with n = kx × ky. At or
// above one texel a pixel it is FILTER_BILINEAR. GLYPHS: `(x, y)` is the
// run's origin on the baseline; glyph i's origin is `x + dx_0 + … + dx_i`
// (the first entry's `dx` is normally 0), and `dy` offsets that glyph alone
// from the baseline; `res` is a GLYPH_STRIKE or a GLYPH_PACK reference; a
// run too long for one record is split, each record with its own origin.
// A glyph of an a1 or a8 strike is a coverage bitmap painted in the run's
// colour; of an rgba8 strike, a colour bitmap composited source-over at its
// entry's `left` and `top` from the origin rounded to a whole pixel, as
// PIXMAP nearest at one texel a pixel would, and the run's colour is not
// read. A picture pack's glyphs are drawn as COLOUR GLYPHS says.
// SURFACE places the latest committed frame of the consumer's raster input
// `input`, `src` of it scaled into `dst`; a surface that has committed no
// frame paints nothing. PICTURE draws entry `entry` of the picture pack
// `res` into `dst` (see PICTURES).
//
// Every drawing operation is translated, then clipped, then composited.
//
// PATHS. A path is a resource: sent once, drawn by FILL_PATH and
// STROKE_PATH any number of times, at any scale. Its data (PATH_FX):
//
//   [x0 fx][y0 fx][x1 fx][y1 fx]   bounding box, inclusive; x0 <= x1,
//                                  y0 <= y1
//   [commands u32][edges u32]      then `commands` commands, each a verb
//                                  byte and its points, [x fx][y fx] each:
//     0 MOVE 1 point   1 LINE 1   2 QUAD 2 (control, end)
//     3 CUBIC 3 (control, control, end)   4 CLOSE 0
//
// in the path's own coordinates. Every subpath begins with MOVE (anything
// but MOVE after CLOSE is invalid); no arcs (a producer converts them to
// cubics). Every point lies inside the box, and the box inside
// ±PATH_COORD_MAX. `edges` is the most flattened segments the path can
// take whatever its transform: 1 a MOVE (its subpath's closing segment), 1
// a LINE, CURVE_SEGMENTS_MAX a QUAD or CUBIC, 0 a CLOSE; it states what a
// consumer checks, and must equal that sum. `commands` and `edges` bound
// the time a path costs, at most PATH_COMMANDS_MAX and PATH_EDGES_MAX and
// at most the consumer's `path_commands` and `path_edges`. The data ends
// with the last command. A path breaking any of this is refused when it
// would become usable, after its digest: never drawn in part.
//
// A path pack (RES_REF kind PATH_PACK) is [count u32][offset u32 × count]
// then the paths: path `i` (selector `i + 1`) runs from its offset, from
// the pack's start, to the next offset or the pack's end; the offsets
// increase and the first is 4 + 4 × count.
//
// Placing. The transform's matrix entries are within ±MATRIX_MAX (a scale
// of at most 32); (tx, ty) plus the translation stay within ±PLACE_MAX on
// each axis. A point (x, y) of the path lands at device
// x' = ((a x + c y + 2^15) >> 16) + tx + translation (arithmetic shift,
// i64), and likewise y'. Every device point is then within 2^27 fx.
// Curves are flattened after the transform, in device fx: a QUAD takes n
// segments, n the least power of two with 12 n² >= d, d the L1 length of
// P0 − 2 P1 + P2; a CUBIC the least with 4 n² >= d, d the larger L1 length
// of P0 − 2 P1 + P2 and P1 − 2 P2 + P3; n at most CURVE_SEGMENTS_MAX. So a
// chord strays at most 3 fx (about a twentieth of a pixel) from its curve
// below that cap. Point i is the Bernstein form at t = i / n with its
// numerator (n³ or n² times the point) computed exactly and then rounded,
// `(num + (2^s >> 1)) >> s` with 2^s the denominator.
//
// Filling. FILL_PATH fills every subpath, closed or not, by `rule`:
// RULE_NONZERO or RULE_EVENODD. A pixel's coverage comes from the signed
// area each segment leaves in each pixel cell of its row (the method font
// rasterisers use). A segment from (x0, y0) to (x1, y1), y0 < y1 (a
// segment going up counts negative, a level one nothing), is cut at each
// pixel row: at a row boundary Y it is at x0 + floor((Y − y0)(x1 − x0) /
// (y1 − y0)). Within a row, a piece from its left end (xl, yl) to its
// right end (xr, yr) is cut at each column boundary X at
// yl + floor((X − xl)(yr − yl) / (xr − xl)) (a vertical piece is one
// cell). A part of it in cell c with downward height dy (fx, signed by
// the segment's direction) between x positions xa and xb (0..=64 within
// the cell) adds 128 dy − dy (xa + xb) to cell c and dy (xa + xb) to cell
// c + 1. Along the row the running sum s of the cells is twice the
// winding-weighted area in 1/4096 pixel: 8192 is a whole pixel inside
// once. Non-zero takes v = min(|s|, 8192); even-odd v = |s| mod 16384,
// folded to 16384 − v above 8192. The coverage is (v × 255 + 4096) >> 13,
// the rounding of an area's coverage at twice its resolution.
// Where contours overlap inside one pixel this is a defined
// approximation, not the true area: the vectors pin it. Rows are
// independent of each other, so any band height gives the same pixels;
// cells left of the drawn columns sum into the first, and those right of
// them do not count. The clip rectangle's area coverage and each rounded
// clip then combine in as for FILL_RRECT.
//
// Stroking. STROKE_PATH strokes each subpath with the pen of a circle of
// diameter `width` in the path's own coordinates carried through the
// matrix (an ellipse under a non-uniform scale, as SVG strokes), filled
// non-zero. `width` is 0..=STROKE_WIDTH_MAX (0 draws nothing); `join` is
// JOIN_MITER, JOIN_ROUND or JOIN_BEVEL; `cap` CAP_BUTT, CAP_ROUND or
// CAP_SQUARE; `miter_limit` is 8.8 fixed point in MITER_MIN..=MITER_MAX;
// the trailing u16 is held for dashes. The outline is one contour an open
// subpath (the left side forward, the end cap, the right side back, the
// start cap), two a closed one; segments of no length are dropped. At a
// vertex the side the path turns away from takes the join and the other
// side passes through the vertex. `join` is used where two commands meet
// and at a closed subpath's start; inside one flattened curve the join is
// round. A subpath whose points all coincide but that has a drawing
// command draws a dot: a disc for round caps, a square along the path's x
// axis for square caps, nothing for butt; a CLOSE counts as a drawing
// command.
//
// The outline's segments are cut and accumulated as FILL_PATH's are, so
// every step is the integer arithmetic stated here, and the stroke covers
// their union: where pieces of the outline lie on one another a pixel is
// covered once. Each row is taken alone. Its height is cut into slabs at
// every end of a segment reaching the row and every crossing of two of
// them inside it (the first height, in fx, at which the two are in the
// other order than at the slab's top; ones that touch do not cross).
// Within a slab, ordered by x at its middle (ties by their order in the
// outline), a segment across which the winding goes from zero to not, or
// back, is accumulated over the slab, down then up; any other is left
// out. A segment so accumulated over consecutive slabs the same way is
// accumulated once over them all. A row in which no segment is left out
// over a slab of some height, and a row more than STROKE_ROW_SEGMENTS
// segments reach, is accumulated as FILL_PATH's: their coverage adds where
// they overlap. The pen's geometry, in the path's
// own coordinates with unit vectors of
// length 2^14: a segment's direction u is the device segment taken back
// through the matrix's adjugate (negated when the determinant is negative),
// shifted right until each part is below 2^15, then u × 2^14 / |u|; its
// left normal is n = (−u.y, u.x). A pen offset k (2^14 units of half the
// width) lands at device ((a k.x + c k.y) × width + 2^30) >> 31, and
// likewise in y with b and d. A segment's sides are p + o and p − o, o
// the device offset of its n. A miter is kept when (2^28 + n1·n2) × limit² >=
// 2^45 and reaches (n1 + n2) × 2^28 / (2^28 + n1·n2), rounded; otherwise
// the join is a bevel. Round joins and caps take the points of the unit
// circle at k × 2π / 64 (UNIT_CIRCLE), every (64 / N)th, that lie strictly
// between the two offsets, N the least of 8, 16, 32 and 64 with
// 3 N² >= 5 r, r = width (|a| + |b| + |c| + |d|) >> 17. Every rounding is
// the floor of the value plus a half.
//
// The rows a path can paint are its box's corners through the transform,
// widened by 1 fx; a stroke's also by the pen's reach, ((|b| + |d|) r' >>
// 16) + 2 fx in y (|a| + |c| in x), with r = width × max(miter_limit when
// the join is a miter, 1.5 as 384) >> 9 and r' = r + (r >> 10) + 4.
//
// PICTURES. A picture pack (`picture_pack`, RES_REF kind PICTURE_PACK) holds
// pictures: each a view box and an ordered list of layers, each a path of
// the pack and a paint, filled by a rule or stroked. PICTURE draws entry
// `entry`, which is below the pack's entries, with its view box `vb` mapped
// onto `dst`. The transform is computed in integers, in i64, dividing
// toward zero and shifting arithmetically:
//
//   a  = (dst.w << 16) / vb.w     d  = (dst.h << 16) / vb.h     b = c = 0
//   tx = dst.x − ((a × vb.x) >> 16)     ty = dst.y − ((d × vb.y) >> 16)
//
// and is held to MATRIX_MAX and PLACE_MAX as a path's is (so a view box
// more than 32 times smaller than its `dst` is a fault). The layers draw
// in order, each exactly as the FILL_PATH (mode 0 or 1, the rule) or
// STROKE_PATH (mode 2, with the layer's join, cap, width and miter limit)
// of that path with this transform would, clipped to `dst` within the
// current clip as CLIP_RECT clips: the record draws as SAVE, CLIP_RECT
// `dst`, the layers, RESTORE. A layer of paint 0 takes its own colour; one
// of paint 1 takes the record's `colour`, or the current colour under the
// flag. A `dst` with `w` or `h` 0 draws nothing. A consumer that draws
// pictures draws fills; a pack whose flags say a layer strokes needs
// `stroke_path` as well, and is refused at its RES_REF without it.
//
// COLOUR GLYPHS. A glyph pack of format GLYPH_PICTURE holds a picture pack
// (`glyph_pack` `pict`, its paths in font units of 64 fx, y down, the origin
// at the pen) and the entry each glyph draws (`cglf`). A run's glyph is its
// position in `cglf`. Referenced with `selector` p (any ppem), each glyph
// draws its entry as the layers of a PICTURE would, with the transform
//
//   a = d = (p << 16) / units_per_em (truncated)    b = c = 0
//   (tx, ty) = the glyph's origin, exactly (not rounded to a pixel)
//
// and no clip of its own. A layer of paint 1 takes the run's `colour`, or
// the current colour under the flag. The pack is usable only when its
// picture pack is valid within the consumer's path limits, with flags the
// consumer draws (as for PICTURE_PACK), and `a` is within MATRIX_MAX; each
// glyph's origin plus the translation is within PLACE_MAX. A consumer takes
// the format only with `picture` and `fill_path` among its operations.
//
// PICTURE PACK FEATURES. A pack's layers may carry gradient paints (its
// `grad` section, each record the PAINT payload above), groups and clip
// layers (modes 3–5), dashed strokes (its `dash` section) and palette
// paints (`pals`); `picture_pack` lays them out. PICTURE draws a group as
// LAYER_BEGIN(view box, alpha, kind 0)/LAYER_END, a clip layer as
// CLIP_PATH with the picture's transform, a dashed layer as
// STROKE_PATH_DASHED; a picture glyph the same with the view box through
// the glyph's transform. The pack's flags say which features it uses and
// its `Summary` how deep it nests, how many clips it holds live and the
// most stops of a gradient: at RES_REF each flag needs its op (`layer`,
// `clip_path`, `dash`, `palette`, the gradient's kind) and each count its
// fact (NotAdmitted, ResourceLimit); at the drawing record the open
// groups plus the pack's depth are held to `layer_depth` (LayerDepth) and
// the live clip paths plus the pack's clips (plus one for the `dst` clip
// under a non-translation matrix) to `clip_paths` (ClipPathOverflow).
//
// FACTS. The consumer's `video.draw` facts behind the limits above:
// `layer_depth` (groups open at once, kinds 0, 1 and 2 together),
// `mask_depth` (masks live at once, at most `layer_depth`), `clip_paths`
// (clip paths live at once, counting CLIP_RECT and PICTURE under a
// matrix) and `gradient_stops` (the most stops of one PAINT or pack
// gradient; a consumer admitting any gradient op declares at least 16).
// Memory: one premultiplied RGBA buffer of band_rows × width × 4 a group
// level, band_rows × width a mask and a clip path, and the PAINT record
// per SAVE level; dashes, shadows and transforms need none. DASH_MAX is a
// constant, not a fact. Refused at manifest parse, not in the stream: an
// `ops` list breaking an implication (`transform` or `clip_path` admits
// `fill_path`; `pattern` admits `pixmap`; `dash` admits `stroke_path`;
// `mask` admits `layer`; `picture` admits `fill_path`), or a gradient op
// without `gradient_stops` >= 16.
//
// FAULTS. On any fault the consumer discards the current frame, keeps its
// last committed output, counts the fault, and skips records by their
// `len` until the next STREAM (`resync`). Faults are never repaired. A
// group open at a fault is dropped with the frame.
// `parse` checks a record alone; `Sequence` checks positions, limits and
// byte accounting. The SHA-256 that makes a resource usable is the
// caller's to compute: this crate carries no hash.
//
// READING. The content type is `Streamed`: a write is whole, a read is any
// split. A consumer keeps a carry buffer, appends what it reads, and calls
// `parse` until it answers `NeedMore`.

use super::picture_pack;
use crate::wire::le;

/// Bytes of every record's header.
pub const HEADER: usize = 4;

/// One device pixel in fx units.
pub const FX_ONE: i32 = 64;

/// Record kinds.
pub const KIND_STREAM: u8 = 0x01;
pub const KIND_END: u8 = 0x02;
pub const KIND_RES_DEF: u8 = 0x10;
pub const KIND_RES_DATA: u8 = 0x11;
pub const KIND_RES_DROP: u8 = 0x12;
pub const KIND_RES_REF: u8 = 0x13;
pub const KIND_FRAME: u8 = 0x20;
pub const KIND_BAND: u8 = 0x21;
pub const KIND_COMMIT: u8 = 0x22;
pub const KIND_SAVE: u8 = 0x30;
pub const KIND_RESTORE: u8 = 0x31;
pub const KIND_CLIP_RECT: u8 = 0x32;
pub const KIND_CLIP_RRECT: u8 = 0x33;
pub const KIND_TRANSLATE: u8 = 0x34;
pub const KIND_CURRENT_COLOR: u8 = 0x35;
pub const KIND_TRANSFORM: u8 = 0x36;
pub const KIND_ALPHA: u8 = 0x37;
pub const KIND_PAINT: u8 = 0x38;
pub const KIND_PALETTE: u8 = 0x39;
pub const KIND_CLIP_PATH: u8 = 0x3A;
pub const KIND_LAYER_BEGIN: u8 = 0x3B;
pub const KIND_LAYER_END: u8 = 0x3C;
pub const KIND_FILTER: u8 = 0x3D;
pub const KIND_FILL_RECT: u8 = 0x40;
pub const KIND_FILL_RRECT: u8 = 0x41;
pub const KIND_BORDER: u8 = 0x42;
pub const KIND_PIXMAP: u8 = 0x43;
pub const KIND_GLYPHS: u8 = 0x44;
pub const KIND_SURFACE: u8 = 0x45;
pub const KIND_PICTURE: u8 = 0x46;
pub const KIND_SHADOW_RRECT: u8 = 0x47;
/// Held for TEXT (a GLYPHS run's text, for exporters): an unknown kind
/// until its payload is specified, and the op name `text` is admitted in no
/// `ops` fact.
pub const KIND_TEXT_RESERVED: u8 = 0x48;
pub const KIND_FILL_ARC_BAND: u8 = 0x49;
pub const KIND_BORDER_SIDES: u8 = 0x4A;
pub const KIND_FILL_PATH: u8 = 0x50;
pub const KIND_STROKE_PATH: u8 = 0x51;
pub const KIND_STROKE_PATH_DASHED: u8 = 0x52;

/// The flag that paints a record in the current colour.
pub const FLAG_CURRENT_COLOR: u8 = 0x01;
/// The flag that paints a record with the state's paint.
pub const FLAG_PAINT: u8 = 0x02;

/// Whether `kind` takes `FLAG_CURRENT_COLOR`.
pub const fn takes_current_color(kind: u8) -> bool {
    matches!(
        kind,
        KIND_FILL_RECT
            | KIND_FILL_RRECT
            | KIND_BORDER
            | KIND_BORDER_SIDES
            | KIND_GLYPHS
            | KIND_FILL_ARC_BAND
            | KIND_FILL_PATH
            | KIND_STROKE_PATH
            | KIND_STROKE_PATH_DASHED
            | KIND_PICTURE
    )
}

/// Whether `kind` takes `FLAG_PAINT`.
pub const fn takes_paint(kind: u8) -> bool {
    matches!(
        kind,
        KIND_FILL_RECT
            | KIND_FILL_RRECT
            | KIND_BORDER
            | KIND_BORDER_SIDES
            | KIND_GLYPHS
            | KIND_FILL_ARC_BAND
            | KIND_FILL_PATH
            | KIND_STROKE_PATH
            | KIND_STROKE_PATH_DASHED
    )
}

/// Payload lengths of the fixed-size kinds, and the fixed parts of the
/// others.
pub const STREAM_LEN: usize = 18;
pub const RES_DEF_FIXED: usize = 40;
pub const RES_DEF_PIXMAP_LEN: usize = RES_DEF_FIXED + 4;
pub const RES_DATA_FIXED: usize = 6;
pub const RES_DROP_LEN: usize = 2;
pub const RES_REF_LEN: usize = 40;
pub const FRAME_LEN: usize = 16;
pub const BAND_LEN: usize = 4;
pub const COMMIT_LEN: usize = 4;
pub const CLIP_RECT_LEN: usize = 16;
pub const CLIP_RRECT_LEN: usize = 48;
pub const TRANSLATE_LEN: usize = 8;
pub const FILL_RECT_LEN: usize = 20;
pub const FILL_RRECT_LEN: usize = 52;
pub const BORDER_LEN: usize = 80;
pub const BORDER_SIDES_LEN: usize = 84;

/// BORDER_SIDES corner rules (see the DRAWING rules).
pub const CORNER_SPLIT: u8 = 0;
pub const CORNER_HORIZONTAL: u8 = 1;
pub const CORNER_VERTICAL: u8 = 2;
/// On CORNER_SPLIT: the vertical side is drawn first.
pub const CORNER_VERTICAL_FIRST: u8 = 0x04;
pub const PIXMAP_LEN: usize = 28;
pub const GLYPHS_FIXED: usize = 16;
pub const GLYPH_ENTRY: usize = 6;
pub const SURFACE_LEN: usize = 28;
pub const CURRENT_COLOR_LEN: usize = 4;
pub const TRANSFORM_LEN: usize = 24;
pub const FILL_PATH_LEN: usize = 32;
pub const STROKE_PATH_LEN: usize = 40;
pub const PICTURE_LEN: usize = 28;
pub const ALPHA_LEN: usize = 4;
pub const PAINT_FIXED: usize = 60;
/// Bytes of one PAINT stop.
pub const PAINT_STOP: usize = 12;
/// Bytes of a PAINT's geometry.
pub const PAINT_GEOMETRY: usize = 32;
pub const PALETTE_LEN: usize = 4;
pub const CLIP_PATH_LEN: usize = 28;
pub const LAYER_BEGIN_LEN: usize = 20;
pub const SHADOW_RRECT_LEN: usize = 64;
pub const FILL_ARC_BAND_LEN: usize = 44;
pub const STROKE_PATH_DASHED_FIXED: usize = 48;
/// Bytes of one dash length.
pub const DASH_LENGTH: usize = 4;

/// The most lengths one STROKE_PATH_DASHED record (or a pack's dash record)
/// carries: a contract constant, not a fact, so every consumer admitting
/// `dash` takes 32.
pub const DASH_MAX: usize = 32;
/// The largest standard deviation of a SHADOW_RRECT's blur, fx (256 pixels).
pub const SHADOW_SIGMA_MAX: i32 = 1 << 14;
/// The blur, fx in device space (0.4 px), below which a SHADOW_RRECT under
/// a non-translation matrix does not go: each pixel reads one mapped point,
/// so a hard edge takes this blur where area coverage antialiases it
/// without a matrix.
pub const SHADOW_AA_SIGMA: i32 = 26;

/// 1.0 in a transform's 16.16 matrix entries.
pub const MATRIX_ONE: i32 = 1 << 16;
/// The largest magnitude of a matrix entry: a scale of 32.
pub const MATRIX_MAX: i32 = 1 << 21;
/// The largest magnitude of a path coordinate, fx (16,384 pixels).
pub const PATH_COORD_MAX: i32 = 1 << 20;
/// The largest magnitude of a path's placement, its transform's
/// translation plus the paint state's, on each axis, fx.
pub const PLACE_MAX: i32 = 1 << 26;
/// The widest stroke, fx in the path's coordinates (1,024 pixels).
pub const STROKE_WIDTH_MAX: i32 = 1 << 16;
/// The most outline segments reaching one pixel row that a stroke covers
/// as their union; a row more reach adds their coverage.
pub const STROKE_ROW_SEGMENTS: u32 = 32;
/// Miter limits, 8.8 fixed point: 1.0 to 16.0.
pub const MITER_MIN: u16 = 1 << 8;
pub const MITER_MAX: u16 = 16 << 8;
/// The most segments one curve is flattened into.
pub const CURVE_SEGMENTS_MAX: u32 = 64;
/// The most commands, and flattened segments, a path may have.
pub const PATH_COMMANDS_MAX: u32 = 65_535;
pub const PATH_EDGES_MAX: u32 = 65_536;

/// Fill rules.
pub const RULE_NONZERO: u8 = 0;
pub const RULE_EVENODD: u8 = 1;
/// Stroke joins.
pub const JOIN_MITER: u8 = 0;
pub const JOIN_ROUND: u8 = 1;
pub const JOIN_BEVEL: u8 = 2;
/// Stroke caps.
pub const CAP_BUTT: u8 = 0;
pub const CAP_ROUND: u8 = 1;
pub const CAP_SQUARE: u8 = 2;

/// PAINT kinds.
pub const PAINT_LINEAR: u8 = 0;
pub const PAINT_RADIAL: u8 = 1;
pub const PAINT_SWEEP: u8 = 2;
pub const PAINT_PATTERN: u8 = 3;
/// Number of allocated paint kinds.
pub const PAINT_KIND_COUNT: u8 = 4;
/// PAINT extend modes.
pub const EXTEND_PAD: u8 = 0;
pub const EXTEND_REPEAT: u8 = 1;
pub const EXTEND_REFLECT: u8 = 2;
/// PAINT flag: the stops interpolate premultiplied.
pub const PAINT_PREMULTIPLIED: u8 = 0x01;
/// PAINT stop kinds.
pub const STOP_RGBA: u8 = 0;
pub const STOP_CURRENT: u8 = 1;
pub const STOP_PALETTE: u8 = 2;
/// LAYER_BEGIN kinds.
pub const LAYER_GROUP: u8 = 0;
pub const LAYER_MASK_ALPHA: u8 = 1;
pub const LAYER_MASK_LUMINANCE: u8 = 2;
pub const LAYER_FILTER: u8 = 3;

/// `sin(k × π / 32) × 2^14`, rounded, for `k` in `0..=16`: a quarter of the
/// unit circle round joins and caps are drawn from. Point `k` of the
/// circle (`k` in `0..64`) is `(cos, sin)` of `k × π / 32`.
pub const UNIT_CIRCLE: [i32; 17] = [
    0, 1606, 3196, 4756, 6270, 7723, 9102, 10394, 11585, 12665, 13623, 14449, 15137, 15679, 16069,
    16305, 16384,
];

/// Point `k` (taken mod 64) of the unit circle, 2^14 units: `(cos, sin)`
/// of `k × π / 32`.
pub const fn unit_circle(k: u32) -> (i32, i32) {
    let k = k % 64;
    let r = (k % 16) as usize;
    let (c, s) = (UNIT_CIRCLE[16 - r], UNIT_CIRCLE[r]);
    match k / 16 {
        0 => (c, s),
        1 => (-s, c),
        2 => (-c, -s),
        _ => (s, -c),
    }
}

/// The most glyphs one GLYPHS record carries.
pub const GLYPHS_MAX: usize = (u16::MAX as usize - GLYPHS_FIXED) / GLYPH_ENTRY;
/// The most bytes one RES_DATA record carries.
pub const RES_DATA_MAX: usize = u16::MAX as usize - RES_DATA_FIXED;
/// The largest whole record.
pub const MAX_RECORD: usize = HEADER + u16::MAX as usize;

/// Payload offsets, per record.
pub mod off {
    pub const STREAM_WIDTH: usize = 0;
    pub const STREAM_HEIGHT: usize = 2;
    pub const STREAM_BAND_ROWS: usize = 4;
    pub const STREAM_MAX_DEPTH: usize = 6;
    pub const STREAM_RESERVED: usize = 7;
    pub const STREAM_MAX_RESOURCES: usize = 8;
    pub const STREAM_RESOURCE_BYTES: usize = 10;
    pub const STREAM_GENERATION: usize = 14;

    pub const RES_ID: usize = 0;
    pub const RES_KIND: usize = 2;
    pub const RES_FORMAT: usize = 3;
    /// RES_DEF: `total_len`; RES_REF: `selector`.
    pub const RES_TOTAL_LEN: usize = 4;
    pub const RES_SELECTOR: usize = 4;
    pub const RES_DIGEST: usize = 8;
    /// RES_DEF of a pixmap: the kind header.
    pub const RES_PIXMAP_WIDTH: usize = 40;
    pub const RES_PIXMAP_HEIGHT: usize = 42;

    pub const RES_DATA_ID: usize = 0;
    pub const RES_DATA_OFFSET: usize = 2;
    pub const RES_DATA_BYTES: usize = 6;

    pub const FRAME_GENERATION: usize = 0;
    pub const FRAME_REVISION: usize = 4;
    pub const FRAME_DAMAGE: usize = 8;

    pub const BAND_Y: usize = 0;
    pub const BAND_ROWS: usize = 2;

    /// The rect that opens CLIP_RECT, CLIP_RRECT, FILL_RECT, FILL_RRECT and
    /// BORDER; the radii that follow it in the rounded kinds.
    pub const RECT: usize = 0;
    pub const RADII: usize = 16;
    pub const FILL_RECT_COLOUR: usize = 16;
    pub const FILL_RRECT_COLOUR: usize = 48;
    pub const BORDER_WIDTHS: usize = 48;
    pub const BORDER_COLOURS: usize = 64;
    pub const BORDER_CORNERS: usize = 80;

    pub const PIXMAP_ID: usize = 0;
    pub const PIXMAP_FILTER: usize = 2;
    pub const PIXMAP_RESERVED: usize = 3;
    pub const PIXMAP_SRC: usize = 4;
    pub const PIXMAP_DST: usize = 12;

    pub const GLYPHS_RES: usize = 0;
    pub const GLYPHS_COUNT: usize = 2;
    pub const GLYPHS_COLOUR: usize = 4;
    pub const GLYPHS_X: usize = 8;
    pub const GLYPHS_Y: usize = 12;
    pub const GLYPHS_ENTRIES: usize = 16;

    pub const SURFACE_INPUT: usize = 0;
    pub const SURFACE_FILTER: usize = 1;
    pub const SURFACE_RESERVED: usize = 2;
    pub const SURFACE_SRC: usize = 4;
    pub const SURFACE_DST: usize = 12;

    /// FILL_PATH and STROKE_PATH: the path, two bytes (rule, or join and
    /// cap), the colour and the transform.
    pub const PATH_ID: usize = 0;
    pub const PATH_RULE: usize = 2;
    pub const PATH_JOIN: usize = 2;
    pub const PATH_RESERVED: usize = 3;
    pub const PATH_CAP: usize = 3;
    pub const PATH_COLOUR: usize = 4;
    pub const PATH_TRANSFORM: usize = 8;
    pub const STROKE_WIDTH: usize = 32;
    pub const STROKE_MITER: usize = 36;
    pub const STROKE_RESERVED: usize = 38;

    pub const PICTURE_RES: usize = 0;
    pub const PICTURE_RESERVED: usize = 2;
    pub const PICTURE_ENTRY: usize = 4;
    pub const PICTURE_DST: usize = 8;
    pub const PICTURE_COLOUR: usize = 24;

    pub const ALPHA_VALUE: usize = 0;
    pub const ALPHA_RESERVED: usize = 1;

    pub const PAINT_KIND: usize = 0;
    pub const PAINT_EXTEND: usize = 1;
    pub const PAINT_FLAGS: usize = 2;
    pub const PAINT_STOPS: usize = 3;
    pub const PAINT_TRANSFORM: usize = 4;
    pub const PAINT_GEOMETRY: usize = 28;
    pub const PAINT_STOP_ENTRIES: usize = 60;
    /// Inside one stop.
    pub const STOP_OFFSET: usize = 0;
    pub const STOP_KIND: usize = 4;
    pub const STOP_RESERVED: usize = 5;
    pub const STOP_INDEX: usize = 6;
    pub const STOP_COLOUR: usize = 8;
    /// Inside the geometry of a pattern paint.
    pub const PATTERN_RES: usize = 0;
    pub const PATTERN_FILTER: usize = 2;
    pub const PATTERN_RESERVED: usize = 3;
    pub const PATTERN_TILE: usize = 4;

    pub const PALETTE_INDEX: usize = 0;
    pub const PALETTE_RESERVED: usize = 2;

    pub const CLIP_PATH_ID: usize = 0;
    pub const CLIP_PATH_RULE: usize = 2;
    pub const CLIP_PATH_RESERVED: usize = 3;
    pub const CLIP_PATH_TRANSFORM: usize = 4;

    pub const LAYER_BOUNDS: usize = 0;
    pub const LAYER_ALPHA: usize = 16;
    pub const LAYER_BLEND: usize = 17;
    pub const LAYER_KIND: usize = 18;
    pub const LAYER_RESERVED: usize = 19;

    /// SHADOW_RRECT: `RECT` and `RADII`, then these.
    pub const SHADOW_SIGMA: usize = 48;
    pub const SHADOW_SPREAD: usize = 52;
    pub const SHADOW_COLOUR: usize = 56;
    pub const SHADOW_INSET: usize = 60;
    pub const SHADOW_RESERVED: usize = 61;

    /// FILL_ARC_BAND: the centre, the inner and outer radii (`[rx, ry]`
    /// each), the two rays' directions (`[x, y]` each), all fx, then the
    /// colour.
    pub const ARC_CENTRE: usize = 0;
    pub const ARC_INNER: usize = 8;
    pub const ARC_OUTER: usize = 16;
    pub const ARC_FROM: usize = 24;
    pub const ARC_TO: usize = 32;
    pub const ARC_COLOUR: usize = 40;

    /// STROKE_PATH_DASHED: the STROKE_PATH fields, then these.
    pub const DASH_OFFSET: usize = 40;
    pub const DASH_COUNT: usize = 44;
    pub const DASH_RESERVED: usize = 46;
    pub const DASH_LENGTHS: usize = 48;
}

/// Resource kinds.
pub const RES_GLYPH_STRIKE: u8 = 1;
pub const RES_PIXMAP: u8 = 2;
pub const RES_GLYPH_PACK: u8 = 3;
pub const RES_PATH: u8 = 4;
pub const RES_PATH_PACK: u8 = 5;
pub const RES_PICTURE_PACK: u8 = 6;

/// The path format byte: commands in i32 fx.
pub const PATH_FX: u8 = 0;
/// RES_REF of a PATH_PACK: the `path` section of the PPK1 picture pack
/// `digest` names.
pub const PATH_PACK_PICTURE: u8 = 1;
/// RES_REF of a PATH_PACK: the `path` section of the `pict` section of the
/// GPK1 glyph pack of format `picture` `digest` names.
pub const PATH_PACK_GLYPHS: u8 = 2;
/// Number of allocated PATH_PACK format bytes.
pub const PATH_PACK_FORMAT_COUNT: u8 = 3;
/// The picture pack format byte: `picture_pack`'s layout.
pub const PICTURE_PPK1: u8 = 0;

/// Pixmap format bytes: positions in `vocabulary::PIXMAP_FORMATS`.
/// `PIXMAP_RGBA8`: bytes red, green, blue, alpha, not premultiplied.
/// `PIXMAP_RGB565`: a little-endian `u16` a pixel, opaque.
pub const PIXMAP_RGBA8: u8 = 0;
pub const PIXMAP_RGB565: u8 = 1;
/// Number of allocated pixmap format bytes.
pub const PIXMAP_FORMAT_COUNT: u8 = 2;

/// Glyph format bytes are `glyph_pack`'s.
pub use super::glyph_pack::{
    FORMAT_A1 as GLYPH_A1, FORMAT_A8 as GLYPH_A8, FORMAT_COUNT as GLYPH_FORMAT_COUNT,
    FORMAT_PICTURE as GLYPH_PICTURE, FORMAT_RGBA8 as GLYPH_RGBA8,
};

/// Sampling filters.
pub const FILTER_NEAREST: u8 = 0;
pub const FILTER_BILINEAR: u8 = 1;
/// The mean of a grid of bilinear samples over the pixel's footprint in
/// the source (PIXMAP and SURFACE; needs `filter_area`).
pub const FILTER_AREA: u8 = 2;
/// Most samples a FILTER_AREA pixel takes along one axis.
pub const AREA_SAMPLES_MAX: u32 = 8;

/// Operation bits, for a consumer's `Limits::ops`: bit positions in
/// `vocabulary::DRAW_OPS`. SAVE and RESTORE are always admitted.
/// `OP_CURRENT_COLOR` admits CURRENT_COLOR and the flag; `FLAG_PAINT`
/// needs the op of the paint in the state, not one of its own. The name
/// `text` is reserved with `KIND_TEXT_RESERVED` and has no bit until its
/// record is specified.
pub const OP_FILL_RECT: u64 = 1 << 0;
pub const OP_FILL_RRECT: u64 = 1 << 1;
pub const OP_BORDER: u64 = 1 << 2;
pub const OP_PIXMAP: u64 = 1 << 3;
pub const OP_GLYPHS: u64 = 1 << 4;
pub const OP_CLIP_RECT: u64 = 1 << 5;
pub const OP_CLIP_RRECT: u64 = 1 << 6;
pub const OP_TRANSLATE: u64 = 1 << 7;
pub const OP_SURFACE: u64 = 1 << 8;
pub const OP_RES_REF: u64 = 1 << 9;
pub const OP_FILL_PATH: u64 = 1 << 10;
pub const OP_STROKE_PATH: u64 = 1 << 11;
pub const OP_CURRENT_COLOR: u64 = 1 << 12;
pub const OP_PICTURE: u64 = 1 << 13;
/// TRANSFORM, and every drawing under a non-translation matrix.
pub const OP_TRANSFORM: u64 = 1 << 14;
/// LAYER_BEGIN of kind LAYER_GROUP, and LAYER_END.
pub const OP_LAYER: u64 = 1 << 15;
pub const OP_ALPHA: u64 = 1 << 16;
pub const OP_GRADIENT_LINEAR: u64 = 1 << 17;
pub const OP_GRADIENT_RADIAL: u64 = 1 << 18;
pub const OP_GRADIENT_SWEEP: u64 = 1 << 19;
pub const OP_PATTERN: u64 = 1 << 20;
/// CLIP_PATH, and CLIP_RECT or a PICTURE under a non-translation matrix.
pub const OP_CLIP_PATH: u64 = 1 << 21;
pub const OP_DASH: u64 = 1 << 22;
pub const OP_SHADOW: u64 = 1 << 23;
/// LAYER_BEGIN of the mask kinds.
pub const OP_MASK: u64 = 1 << 24;
/// PALETTE, and a pack with palette paints.
pub const OP_PALETTE: u64 = 1 << 25;
/// PIXMAP and SURFACE with FILTER_AREA.
pub const OP_FILTER_AREA: u64 = 1 << 26;
pub const OP_ARC_BAND: u64 = 1 << 27;
/// FILTER, and LAYER_BEGIN of kind LAYER_FILTER.
pub const OP_FILTER: u64 = 1 << 28;
pub const OP_BORDER_SIDES: u64 = 1 << 29;
/// Number of allocated operation bits.
pub const OP_COUNT: u8 = 30;
/// Every allocated operation bit.
pub const OPS_ALL: u64 = (1 << OP_COUNT) - 1;

/// The op a PAINT of `kind` needs, `None` for an unallocated kind.
pub const fn paint_op(kind: u8) -> Option<u64> {
    match kind {
        PAINT_LINEAR => Some(OP_GRADIENT_LINEAR),
        PAINT_RADIAL => Some(OP_GRADIENT_RADIAL),
        PAINT_SWEEP => Some(OP_GRADIENT_SWEEP),
        PAINT_PATTERN => Some(OP_PATTERN),
        _ => None,
    }
}

/// Bytes in one pixel of a pixmap `format`, or `None` for an unallocated
/// byte.
pub const fn pixmap_bytes_per_pixel(format: u8) -> Option<u32> {
    match format {
        PIXMAP_RGBA8 => Some(4),
        PIXMAP_RGB565 => Some(2),
        _ => None,
    }
}

/// A rectangle in fx.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

/// Corner radii in fx: `[rx, ry]` for the top-left, top-right, bottom-right
/// and bottom-left corners.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Radii(pub [[i32; 2]; 4]);

/// A rectangle in whole device pixels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PRect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

/// `[r, g, b, a]`, sRGB-encoded, not premultiplied.
pub type Colour = [u8; 4];

/// Where a path is drawn: a 16.16 matrix and a translation in fx, SVG's
/// order (`x' = a x + c y + tx`, `y' = b x + d y + ty`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transform {
    pub a: i32,
    pub b: i32,
    pub c: i32,
    pub d: i32,
    pub tx: i32,
    pub ty: i32,
}

impl Transform {
    /// The identity.
    pub const IDENTITY: Transform = Transform::at(0, 0);

    /// No scale, no rotation, at `(tx, ty)`.
    pub const fn at(tx: i32, ty: i32) -> Transform {
        Transform {
            a: MATRIX_ONE,
            b: 0,
            c: 0,
            d: MATRIX_ONE,
            tx,
            ty,
        }
    }

    /// Whether the linear part is the identity: a translation-only matrix.
    pub const fn is_translation(&self) -> bool {
        self.a == MATRIX_ONE && self.b == 0 && self.c == 0 && self.d == MATRIX_ONE
    }
}

/// `s · r` by the MATRIX rule of the header, in i64 with arithmetic
/// shifts: a point maps as `s(r(p))`. `BadGeometry` when a linear entry of
/// the result leaves `MATRIX_MAX`; `FxOverflow` when its translation leaves
/// `PLACE_MAX` (the linear part not the identity) or i32 (the identity).
pub fn compose(s: &Transform, r: &Transform) -> Result<Transform, Fault> {
    let (sa, sb, sc, sd) = (
        i64::from(s.a),
        i64::from(s.b),
        i64::from(s.c),
        i64::from(s.d),
    );
    let (ra, rb, rc, rd) = (
        i64::from(r.a),
        i64::from(r.b),
        i64::from(r.c),
        i64::from(r.d),
    );
    let round = |v: i64| (v + (1 << 15)) >> 16;
    let a = round(sa * ra + sc * rb);
    let b = round(sb * ra + sd * rb);
    let c = round(sa * rc + sc * rd);
    let d = round(sb * rc + sd * rd);
    if [a, b, c, d]
        .iter()
        .any(|m| m.unsigned_abs() > MATRIX_MAX as u64)
    {
        return Err(Fault::BadGeometry);
    }
    let tx = round(sa * i64::from(r.tx) + sc * i64::from(r.ty)) + i64::from(s.tx);
    let ty = round(sb * i64::from(r.tx) + sd * i64::from(r.ty)) + i64::from(s.ty);
    let m = Transform {
        a: a as i32,
        b: b as i32,
        c: c as i32,
        d: d as i32,
        tx: i32::try_from(tx).map_err(|_| Fault::FxOverflow)?,
        ty: i32::try_from(ty).map_err(|_| Fault::FxOverflow)?,
    };
    if !m.is_translation()
        && (tx.unsigned_abs() > PLACE_MAX as u64 || ty.unsigned_abs() > PLACE_MAX as u64)
    {
        return Err(Fault::FxOverflow);
    }
    Ok(m)
}

/// A STREAM record's fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stream {
    pub width: u16,
    pub height: u16,
    /// Band height in rows; 0 for an unbanded stream.
    pub band_rows: u16,
    pub max_depth: u8,
    pub max_resources: u16,
    pub resource_bytes: u32,
    pub generation: u32,
}

/// A RES_DEF record's fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResDef {
    pub id: u16,
    /// `RES_GLYPH_STRIKE`, `RES_PIXMAP` or `RES_PATH`.
    pub kind: u8,
    pub format: u8,
    pub total_len: u32,
    pub digest: [u8; 32],
    /// A pixmap's extent; zero for a strike.
    pub width: u16,
    pub height: u16,
}

/// A RES_REF record's fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResRef {
    pub id: u16,
    /// `RES_GLYPH_STRIKE`, `RES_GLYPH_PACK`, `RES_PATH`, `RES_PATH_PACK`
    /// or `RES_PICTURE_PACK`.
    pub kind: u8,
    pub format: u8,
    /// A glyph pack's strike, by ppem; a path pack's path, from 1; zero
    /// for a strike, a path or a picture pack.
    pub selector: u32,
    pub digest: [u8; 32],
}

/// A GLYPHS record, borrowing its entries from the read buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Glyphs<'a> {
    pub res: u16,
    pub colour: Colour,
    /// Painted in the current colour; `colour` is then zero.
    pub current: bool,
    /// Painted with the state's paint; `colour`'s rgb is then zero and its
    /// alpha multiplies the paint.
    pub paint: bool,
    pub x: i32,
    pub y: i32,
    /// `GLYPH_ENTRY` bytes a glyph.
    entries: &'a [u8],
}

impl<'a> Glyphs<'a> {
    /// A run over `entries`, which is `GLYPH_ENTRY` bytes a glyph (written
    /// with `glyph_entry`). `None` when it is not a whole number of
    /// entries or holds more than `GLYPHS_MAX`.
    pub fn new(res: u16, colour: Colour, x: i32, y: i32, entries: &'a [u8]) -> Option<Self> {
        if !entries.len().is_multiple_of(GLYPH_ENTRY) || entries.len() / GLYPH_ENTRY > GLYPHS_MAX {
            return None;
        }
        Some(Self {
            res,
            colour,
            current: false,
            paint: false,
            x,
            y,
            entries,
        })
    }

    /// Glyphs in the run.
    pub fn count(&self) -> usize {
        self.entries.len() / GLYPH_ENTRY
    }

    /// Glyph `i` as `(index in the strike, dx, dy)`.
    pub fn glyph(&self, i: usize) -> Option<(u16, i16, i16)> {
        let e = self.entries.get(i * GLYPH_ENTRY..(i + 1) * GLYPH_ENTRY)?;
        Some((
            u16::from_le_bytes([e[0], e[1]]),
            i16::from_le_bytes([e[2], e[3]]),
            i16::from_le_bytes([e[4], e[5]]),
        ))
    }

    /// The run's glyphs, in order.
    pub fn iter(&self) -> impl Iterator<Item = (u16, i16, i16)> + 'a {
        self.entries.chunks_exact(GLYPH_ENTRY).map(|e| {
            (
                u16::from_le_bytes([e[0], e[1]]),
                i16::from_le_bytes([e[2], e[3]]),
                i16::from_le_bytes([e[4], e[5]]),
            )
        })
    }

    /// The entries as they sit in the record.
    pub fn entries(&self) -> &'a [u8] {
        self.entries
    }
}

/// The six bytes of one GLYPHS entry.
pub const fn glyph_entry(glyph: u16, dx: i16, dy: i16) -> [u8; GLYPH_ENTRY] {
    let g = glyph.to_le_bytes();
    let x = dx.to_le_bytes();
    let y = dy.to_le_bytes();
    [g[0], g[1], x[0], x[1], y[0], y[1]]
}

/// A PAINT's geometry, by kind (see PAINTS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Geometry {
    /// The line from `(x0, y0)` to `(x1, y1)`, fx.
    Linear { x0: i32, y0: i32, x1: i32, y1: i32 },
    /// Two-point conical from circle 0 to circle 1, fx.
    Radial {
        cx0: i32,
        cy0: i32,
        r0: i32,
        cx1: i32,
        cy1: i32,
        r1: i32,
    },
    /// Angles in 1/65,536 turn from +x toward +y.
    Sweep {
        cx: i32,
        cy: i32,
        start: i32,
        end: i32,
    },
    /// `tile` of pixmap `res`, sampled with `filter`.
    Pattern { res: u16, filter: u8, tile: PRect },
}

impl Geometry {
    /// `PAINT_*`.
    pub const fn kind(&self) -> u8 {
        match self {
            Geometry::Linear { .. } => PAINT_LINEAR,
            Geometry::Radial { .. } => PAINT_RADIAL,
            Geometry::Sweep { .. } => PAINT_SWEEP,
            Geometry::Pattern { .. } => PAINT_PATTERN,
        }
    }
}

/// One stop of a PAINT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stop {
    /// 16.16, signed.
    pub offset: i32,
    /// `STOP_*`.
    pub kind: u8,
    /// A palette entry under `STOP_PALETTE`; zero otherwise.
    pub index: u16,
    /// The colour under `STOP_RGBA`; rgb zero and the alpha alone
    /// otherwise.
    pub colour: Colour,
}

/// The twelve bytes of one PAINT stop.
pub const fn stop_entry(stop: &Stop) -> [u8; PAINT_STOP] {
    let o = stop.offset.to_le_bytes();
    let i = stop.index.to_le_bytes();
    let c = stop.colour;
    [
        o[0], o[1], o[2], o[3], stop.kind, 0, i[0], i[1], c[0], c[1], c[2], c[3],
    ]
}

/// A PAINT record, borrowing its stops from the read buffer. The same
/// bytes are a picture pack's gradient record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Paint<'a> {
    /// `EXTEND_*`.
    pub extend: u8,
    /// `PAINT_PREMULTIPLIED`.
    pub premultiplied: bool,
    /// The paint's own transform, paint space to the geometry space.
    pub transform: Transform,
    pub geometry: Geometry,
    /// `PAINT_STOP` bytes a stop.
    stops: &'a [u8],
}

impl<'a> Paint<'a> {
    /// A paint over `stops`, which is `PAINT_STOP` bytes a stop (written
    /// with `stop_entry`). `None` when it is not a whole number of stops or
    /// holds more than a byte counts.
    pub fn new(
        extend: u8,
        premultiplied: bool,
        transform: Transform,
        geometry: Geometry,
        stops: &'a [u8],
    ) -> Option<Self> {
        if !stops.len().is_multiple_of(PAINT_STOP)
            || stops.len() / PAINT_STOP > usize::from(u8::MAX)
        {
            return None;
        }
        Some(Self {
            extend,
            premultiplied,
            transform,
            geometry,
            stops,
        })
    }

    /// `PAINT_*`.
    pub const fn kind(&self) -> u8 {
        self.geometry.kind()
    }

    /// Stops in the paint.
    pub fn count(&self) -> usize {
        self.stops.len() / PAINT_STOP
    }

    /// Stop `i`.
    pub fn stop(&self, i: usize) -> Option<Stop> {
        let e = self.stops.get(i * PAINT_STOP..(i + 1) * PAINT_STOP)?;
        Some(Stop {
            offset: le::read_i32(e, off::STOP_OFFSET),
            kind: e[off::STOP_KIND],
            index: le::read_u16(e, off::STOP_INDEX),
            colour: colour_at(e, off::STOP_COLOUR),
        })
    }

    /// The stops, in order.
    pub fn iter(&self) -> impl Iterator<Item = Stop> + 'a {
        self.stops.chunks_exact(PAINT_STOP).map(|e| Stop {
            offset: le::read_i32(e, off::STOP_OFFSET),
            kind: e[off::STOP_KIND],
            index: le::read_u16(e, off::STOP_INDEX),
            colour: colour_at(e, off::STOP_COLOUR),
        })
    }

    /// The stops as they sit in the record.
    pub fn stops(&self) -> &'a [u8] {
        self.stops
    }
}

/// A STROKE_PATH_DASHED record, borrowing its lengths from the read
/// buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dashed<'a> {
    pub path: u16,
    /// `JOIN_*`.
    pub join: u8,
    /// `CAP_*`.
    pub cap: u8,
    pub colour: Colour,
    pub current: bool,
    pub paint: bool,
    pub transform: Transform,
    /// fx, in the path's coordinates.
    pub width: i32,
    /// 8.8 fixed point.
    pub miter_limit: u16,
    /// Into the pattern at each subpath's start, fx in path units.
    pub offset: i32,
    /// `DASH_LENGTH` bytes a length, little-endian fx.
    lengths: &'a [u8],
}

impl<'a> Dashed<'a> {
    /// A dashed stroke over `lengths`, which is `DASH_LENGTH` bytes a
    /// length (each an fx `i32` in little-endian bytes). `None` when it is
    /// not a whole number of lengths; the count's own rules (even,
    /// `2..=DASH_MAX`) are `parse`'s and `write`'s.
    #[allow(
        clippy::too_many_arguments,
        reason = "the dashed STROKE_PATH constructor: one argument a field of the record it builds, in wire order"
    )]
    pub fn new(
        path: u16,
        join: u8,
        cap: u8,
        colour: Colour,
        transform: Transform,
        width: i32,
        miter_limit: u16,
        offset: i32,
        lengths: &'a [u8],
    ) -> Option<Self> {
        if !lengths.len().is_multiple_of(DASH_LENGTH) {
            return None;
        }
        Some(Self {
            path,
            join,
            cap,
            colour,
            current: false,
            paint: false,
            transform,
            width,
            miter_limit,
            offset,
            lengths,
        })
    }

    /// Lengths in the pattern.
    pub fn count(&self) -> usize {
        self.lengths.len() / DASH_LENGTH
    }

    /// Length `i`, fx.
    pub fn length(&self, i: usize) -> Option<i32> {
        self.lengths
            .get(i * DASH_LENGTH..(i + 1) * DASH_LENGTH)
            .map(|e| le::read_i32(e, 0))
    }

    /// The lengths, in order.
    pub fn iter(&self) -> impl Iterator<Item = i32> + 'a {
        self.lengths
            .chunks_exact(DASH_LENGTH)
            .map(|e| le::read_i32(e, 0))
    }

    /// The lengths as they sit in the record.
    pub fn lengths(&self) -> &'a [u8] {
        self.lengths
    }
}

/// One record. Borrowed fields point into the read buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Record<'a> {
    Stream(Stream),
    End,
    ResDef(ResDef),
    ResData {
        id: u16,
        offset: u32,
        bytes: &'a [u8],
    },
    ResDrop {
        id: u16,
    },
    ResRef(ResRef),
    Frame {
        generation: u32,
        revision: u32,
        damage: PRect,
    },
    Band {
        y: u16,
        rows: u16,
    },
    Commit {
        revision: u32,
    },
    Save,
    Restore,
    ClipRect(Rect),
    ClipRRect {
        rect: Rect,
        radii: Radii,
    },
    Translate {
        dx: i32,
        dy: i32,
    },
    CurrentColor(Colour),
    /// `M ← M · transform`.
    Transform(Transform),
    Alpha(u8),
    Paint(Paint<'a>),
    Palette(u16),
    ClipPath {
        path: u16,
        /// `RULE_*`.
        rule: u8,
        transform: Transform,
    },
    LayerBegin {
        bounds: Rect,
        alpha: u8,
        /// `LAYER_*`.
        kind: u8,
    },
    LayerEnd,
    /// `current`: painted in the current colour, `colour` zero. `paint`:
    /// painted with the state's paint, `colour`'s rgb zero.
    FillRect {
        rect: Rect,
        colour: Colour,
        current: bool,
        paint: bool,
    },
    FillRRect {
        rect: Rect,
        radii: Radii,
        colour: Colour,
        current: bool,
        paint: bool,
    },
    Border {
        rect: Rect,
        radii: Radii,
        /// Top, right, bottom, left.
        widths: [i32; 4],
        colours: [Colour; 4],
        /// Every side in the current colour, `colours` zero.
        current: bool,
        /// Every side in the state's paint, each colour's rgb zero.
        paint: bool,
    },
    /// A BORDER drawn side by side, with a rule at each corner.
    BorderSides(BorderSides),
    Pixmap {
        id: u16,
        filter: u8,
        src: PRect,
        dst: Rect,
    },
    Glyphs(Glyphs<'a>),
    Surface {
        input: u8,
        filter: u8,
        src: PRect,
        dst: Rect,
    },
    FillPath {
        path: u16,
        /// `RULE_*`.
        rule: u8,
        colour: Colour,
        current: bool,
        paint: bool,
        transform: Transform,
    },
    StrokePath {
        path: u16,
        /// `JOIN_*`.
        join: u8,
        /// `CAP_*`.
        cap: u8,
        colour: Colour,
        current: bool,
        paint: bool,
        transform: Transform,
        /// fx, in the path's coordinates.
        width: i32,
        /// 8.8 fixed point.
        miter_limit: u16,
    },
    StrokePathDashed(Dashed<'a>),
    Picture {
        /// A picture pack.
        res: u16,
        /// The picture, from 0.
        entry: u32,
        dst: Rect,
        /// What layers of paint 1 take; zero under `current`.
        colour: Colour,
        current: bool,
    },
    ShadowRRect {
        rect: Rect,
        radii: Radii,
        /// The blur's standard deviation, fx, `0..=SHADOW_SIGMA_MAX`.
        sigma: i32,
        /// fx, within `PATH_COORD_MAX`; negative insets.
        spread: i32,
        colour: Colour,
        inset: bool,
    },
    FillArcBand(ArcBand),
    /// A filter program, for the LAYER_BEGIN of kind LAYER_FILTER after it.
    Filter(filter::Program<'a>),
}

/// A BORDER_SIDES record: a BORDER's fields and a rule at each corner,
/// top-left, top-right, bottom-right, bottom-left (`CORNER_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BorderSides {
    pub rect: Rect,
    pub radii: Radii,
    /// Top, right, bottom, left.
    pub widths: [i32; 4],
    pub colours: [Colour; 4],
    pub corners: [u8; 4],
    /// Every side in the current colour, `colours` zero.
    pub current: bool,
    /// Every side in the state's paint, each colour's rgb zero.
    pub paint: bool,
}

/// A FILL_ARC_BAND: the part of the ring between two ellipses about one
/// centre that lies between two rays from it, all fx in current
/// coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArcBand {
    pub centre: [i32; 2],
    /// The inner ellipse's `[rx, ry]`, `0..=PATH_COORD_MAX`; a zero leaves
    /// no hole.
    pub inner: [i32; 2],
    /// The outer ellipse's `[rx, ry]`, `0..=PATH_COORD_MAX`.
    pub outer: [i32; 2],
    /// The direction the band starts at, and the one it ends at, turning
    /// from +x toward +y (clockwise on the screen); each within
    /// `±PATH_COORD_MAX`, not zero. The same direction for both is the
    /// whole ring.
    pub from: [i32; 2],
    pub to: [i32; 2],
    /// Zero under `current`; rgb zero under `paint`.
    pub colour: Colour,
    pub current: bool,
    pub paint: bool,
}

/// Why a stream is refused. Every fault ends the frame in progress; the
/// consumer skips to the next STREAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// A kind byte this contract does not allocate.
    UnknownKind,
    /// A flags byte other than zero, `FLAG_CURRENT_COLOR` on a kind that
    /// takes it or `FLAG_PAINT` on a kind that takes it; both flags at
    /// once.
    BadFlags,
    /// A fixed-size kind with another `len`, or a variable one whose `len`
    /// its fields cannot fill.
    BadLen,
    /// A non-zero reserved byte.
    Reserved,
    /// A record that cannot fit the reader's carry buffer.
    Oversize,
    /// An enumerated byte outside its values: a filter, a resource kind or
    /// format, a selector on a kind that takes none, a fill rule, join or
    /// cap, a miter limit outside `MITER_MIN..=MITER_MAX`, a layer, paint,
    /// extend or stop kind, a shadow's inset byte, a dash count odd or
    /// outside `2..=DASH_MAX`.
    BadValue,
    /// A negative extent, radius or width; an empty surface; a pixmap
    /// source with `w` or `h` 0; a matrix entry past `MATRIX_MAX` (a
    /// record's own, or the composition of one onto the state's); a stroke
    /// width past `STROKE_WIDTH_MAX`; a paint coordinate, dash offset,
    /// dash length or shadow spread past `PATH_COORD_MAX`, a negative paint
    /// radius or dash length, a shadow sigma outside `0..=SHADOW_SIGMA_MAX`.
    BadGeometry,
    /// A gradient with no stops or a pattern with any, stops out of order,
    /// more than the consumer's `gradient_stops`, or a palette stop in a
    /// stream PAINT.
    BadStops,
    /// A `FLAG_PAINT` record with no paint in the state.
    NoPaint,
    /// FILL_RRECT, BORDER, CLIP_RRECT or a bitmap GLYPHS run under a
    /// non-translation matrix.
    UnderTransform,
    /// A group opened past `layer_depth`.
    LayerDepth,
    /// RESTORE across a group boundary, or LAYER_END over an unrestored
    /// SAVE or with no group open.
    LayerUnbalanced,
    /// BAND, COMMIT or END with a group open.
    LayerOpen,
    /// A mask group not followed by a LAYER_BEGIN of kind LAYER_GROUP.
    MaskUnused,
    /// A mask opened past `mask_depth`.
    MaskDepth,
    /// FILTER not followed by a LAYER_BEGIN of kind LAYER_FILTER, or one
    /// without a FILTER just before it.
    FilterUnpaired,
    /// A filter group opened inside a filter group.
    FilterNested,
    /// A filter program reaching past the consumer's `filter_reach`, or
    /// writing more result slots than its `filter_results`.
    FilterLimit,
    /// More than `clip_paths` live clip paths, counting a CLIP_RECT or
    /// PICTURE under a non-translation matrix and a pack's own clips.
    ClipPathOverflow,
    /// A dashed stroke that would cut more dashes than `path_edges`.
    DashLimit,
    /// A resource definition whose `total_len` its kind and extent do not
    /// give.
    BadResource,
    /// A record out of position: anything but STREAM outside a stream, a
    /// FRAME inside a frame, drawing or paint state outside a frame (or
    /// outside a band in a banded stream), a BAND in an unbanded stream,
    /// COMMIT or END where no frame or stream is open to close.
    OutOfPosition,
    /// A STREAM past the consumer's limits, or unbanded (or banded too
    /// tall) for a consumer that retains nothing.
    StreamLimit,
    /// A FRAME whose generation is not the stream's.
    Generation,
    /// A FRAME whose revision does not increase, or a COMMIT whose revision
    /// is not its FRAME's.
    Revision,
    /// A damage region empty or outside the surface.
    BadDamage,
    /// Damage that is not the whole surface, on a consumer that retains
    /// records.
    PartialDamage,
    /// A band out of order, overlapping, outside the damage rows, empty or
    /// taller than `band_rows`.
    BadBand,
    /// RESTORE on an empty stack.
    StackUnderflow,
    /// SAVE nesting past `max_depth`.
    StackOverflow,
    /// More than `max_depth` live rounded clips.
    ClipOverflow,
    /// An fx sum leaving i32, a composed translation past `PLACE_MAX`, or a
    /// rectangle's corner past `PATH_COORD_MAX` under a non-translation
    /// matrix.
    FxOverflow,
    /// An operation, pixmap format or glyph format the consumer does not
    /// admit, or a picture pack whose flags need one.
    NotAdmitted,
    /// A resource id past `max_resources`, a definition past
    /// `resource_bytes`, a redefinition of a live id, or a path (alone or
    /// in a picture pack) past the consumer's `path_commands` or
    /// `path_edges`; a picture pack whose depth, clips or stops pass the
    /// consumer's `layer_depth`, `clip_paths` or `gradient_stops`.
    ResourceLimit,
    /// RES_DATA for a resource that is not being filled, or reaching past
    /// its `total_len`.
    ResourceData,
    /// A record naming a resource that is not live, not usable, or of the
    /// wrong kind; a resource whose bytes failed their digest, or are not
    /// the strike, path or picture pack they are defined or referenced as;
    /// a reference the consumer could not resolve.
    ResourceUnusable,
    /// A glyph index past its strike.
    GlyphIndex,
    /// A pixmap source reaching outside its pixmap.
    PixmapSource,
    /// A SURFACE input past the consumer's surfaces.
    SurfaceInput,
    /// A frame larger than the consumer retains.
    FrameTooLarge,
    /// A picture entry past its pack.
    PictureEntry,
}

/// The outcome of `parse`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parse<'a> {
    /// A whole record, and how many bytes of the buffer it occupied.
    Record {
        record: Record<'a>,
        consumed: usize,
    },
    /// The buffer ends inside a record; read more and call again.
    NeedMore,
    Fault(Fault),
}

fn rect_at(b: &[u8], at: usize) -> Result<Rect, Fault> {
    let r = Rect {
        x: le::read_i32(b, at),
        y: le::read_i32(b, at + 4),
        w: le::read_i32(b, at + 8),
        h: le::read_i32(b, at + 12),
    };
    if r.w < 0 || r.h < 0 {
        return Err(Fault::BadGeometry);
    }
    Ok(r)
}

fn radii_at(b: &[u8], at: usize) -> Result<Radii, Fault> {
    let mut radii = [[0i32; 2]; 4];
    for (i, corner) in radii.iter_mut().enumerate() {
        for (j, v) in corner.iter_mut().enumerate() {
            *v = le::read_i32(b, at + 8 * i + 4 * j);
            if *v < 0 {
                return Err(Fault::BadGeometry);
            }
        }
    }
    Ok(Radii(radii))
}

fn prect_at(b: &[u8], at: usize) -> PRect {
    PRect {
        x: le::read_u16(b, at),
        y: le::read_u16(b, at + 2),
        w: le::read_u16(b, at + 4),
        h: le::read_u16(b, at + 6),
    }
}

fn colour_at(b: &[u8], at: usize) -> Colour {
    [b[at], b[at + 1], b[at + 2], b[at + 3]]
}

fn digest_at(b: &[u8], at: usize) -> [u8; 32] {
    let mut d = [0u8; 32];
    d.copy_from_slice(&b[at..at + 32]);
    d
}

/// The payload length a fixed-size `kind` has, `None` for a variable or
/// unknown one.
const fn fixed_len(kind: u8) -> Option<usize> {
    Some(match kind {
        KIND_STREAM => STREAM_LEN,
        KIND_END | KIND_SAVE | KIND_RESTORE => 0,
        KIND_RES_DROP => RES_DROP_LEN,
        KIND_RES_REF => RES_REF_LEN,
        KIND_FRAME => FRAME_LEN,
        KIND_BAND => BAND_LEN,
        KIND_COMMIT => COMMIT_LEN,
        KIND_CLIP_RECT => CLIP_RECT_LEN,
        KIND_CLIP_RRECT => CLIP_RRECT_LEN,
        KIND_TRANSLATE => TRANSLATE_LEN,
        KIND_FILL_RECT => FILL_RECT_LEN,
        KIND_FILL_RRECT => FILL_RRECT_LEN,
        KIND_BORDER => BORDER_LEN,
        KIND_BORDER_SIDES => BORDER_SIDES_LEN,
        KIND_PIXMAP => PIXMAP_LEN,
        KIND_SURFACE => SURFACE_LEN,
        KIND_CURRENT_COLOR => CURRENT_COLOR_LEN,
        KIND_TRANSFORM => TRANSFORM_LEN,
        KIND_ALPHA => ALPHA_LEN,
        KIND_PALETTE => PALETTE_LEN,
        KIND_CLIP_PATH => CLIP_PATH_LEN,
        KIND_LAYER_BEGIN => LAYER_BEGIN_LEN,
        KIND_LAYER_END => 0,
        KIND_FILL_PATH => FILL_PATH_LEN,
        KIND_STROKE_PATH => STROKE_PATH_LEN,
        KIND_PICTURE => PICTURE_LEN,
        KIND_SHADOW_RRECT => SHADOW_RRECT_LEN,
        KIND_FILL_ARC_BAND => FILL_ARC_BAND_LEN,
        _ => return None,
    })
}

/// Whether `kind` is a variable-length kind.
const fn variable_len(kind: u8) -> bool {
    matches!(
        kind,
        KIND_RES_DEF
            | KIND_RES_DATA
            | KIND_GLYPHS
            | KIND_PAINT
            | KIND_STROKE_PATH_DASHED
            | KIND_FILTER
    )
}

/// The colour at `at`: zero under the current-colour flag, rgb zero under
/// the paint flag, where any other bytes are a fault.
fn paint_at(b: &[u8], at: usize, current: bool, paint: bool) -> Result<Colour, Fault> {
    let c = colour_at(b, at);
    if !valid_paint(&c, current, paint) {
        return Err(Fault::Reserved);
    }
    Ok(c)
}

/// A coordinate within `±PATH_COORD_MAX`.
const fn coord_ok(v: i32) -> bool {
    v.unsigned_abs() <= PATH_COORD_MAX as u32
}

/// The PAINT payload at `p` (the whole payload, so the stop count is held
/// to `len`): a stream record, or a picture pack's gradient record when
/// `palette_stops` admits `STOP_PALETTE`.
pub fn parse_paint(p: &[u8], palette_stops: bool) -> Result<Paint<'_>, Fault> {
    if p.len() < PAINT_FIXED {
        return Err(Fault::BadLen);
    }
    let kind = p[off::PAINT_KIND];
    let extend = p[off::PAINT_EXTEND];
    if kind >= PAINT_KIND_COUNT || extend > EXTEND_REFLECT {
        return Err(Fault::BadValue);
    }
    let flags = p[off::PAINT_FLAGS];
    if flags & !PAINT_PREMULTIPLIED != 0 {
        return Err(Fault::Reserved);
    }
    let stops = usize::from(p[off::PAINT_STOPS]);
    if p.len() != PAINT_FIXED + stops * PAINT_STOP {
        return Err(Fault::BadLen);
    }
    if (kind == PAINT_PATTERN) != (stops == 0) {
        return Err(Fault::BadStops);
    }
    let transform = transform_at(p, off::PAINT_TRANSFORM)?;
    let g = &p[off::PAINT_GEOMETRY..off::PAINT_GEOMETRY + PAINT_GEOMETRY];
    let used = match kind {
        PAINT_LINEAR | PAINT_SWEEP => 16,
        PAINT_RADIAL => 24,
        _ => 12,
    };
    if g[used..].iter().any(|b| *b != 0) {
        return Err(Fault::Reserved);
    }
    let fx = |i: usize| le::read_i32(g, 4 * i);
    let geometry = match kind {
        PAINT_LINEAR => {
            if !(0..4).all(|i| coord_ok(fx(i))) {
                return Err(Fault::BadGeometry);
            }
            Geometry::Linear {
                x0: fx(0),
                y0: fx(1),
                x1: fx(2),
                y1: fx(3),
            }
        }
        PAINT_RADIAL => {
            if !(0..6).all(|i| coord_ok(fx(i))) || fx(2) < 0 || fx(5) < 0 {
                return Err(Fault::BadGeometry);
            }
            Geometry::Radial {
                cx0: fx(0),
                cy0: fx(1),
                r0: fx(2),
                cx1: fx(3),
                cy1: fx(4),
                r1: fx(5),
            }
        }
        PAINT_SWEEP => {
            if !coord_ok(fx(0)) || !coord_ok(fx(1)) {
                return Err(Fault::BadGeometry);
            }
            Geometry::Sweep {
                cx: fx(0),
                cy: fx(1),
                start: fx(2),
                end: fx(3),
            }
        }
        _ => {
            if g[off::PATTERN_RESERVED] != 0 {
                return Err(Fault::Reserved);
            }
            let filter = g[off::PATTERN_FILTER];
            if filter > FILTER_BILINEAR {
                return Err(Fault::BadValue);
            }
            let tile = prect_at(g, off::PATTERN_TILE);
            if tile.w == 0 || tile.h == 0 {
                return Err(Fault::BadGeometry);
            }
            Geometry::Pattern {
                res: le::read_u16(g, off::PATTERN_RES),
                filter,
                tile,
            }
        }
    };
    let entries = &p[off::PAINT_STOP_ENTRIES..];
    let mut last = i32::MIN;
    for e in entries.chunks_exact(PAINT_STOP) {
        let offset = le::read_i32(e, off::STOP_OFFSET);
        if offset < last {
            return Err(Fault::BadStops);
        }
        last = offset;
        let kind = e[off::STOP_KIND];
        if kind > STOP_PALETTE {
            return Err(Fault::BadValue);
        }
        if kind == STOP_PALETTE && !palette_stops {
            return Err(Fault::BadStops);
        }
        let index = le::read_u16(e, off::STOP_INDEX);
        let c = colour_at(e, off::STOP_COLOUR);
        if e[off::STOP_RESERVED] != 0
            || (kind != STOP_PALETTE && index != 0)
            || (kind != STOP_RGBA && (c[0] | c[1] | c[2]) != 0)
        {
            return Err(Fault::Reserved);
        }
    }
    Ok(Paint {
        extend,
        premultiplied: flags & PAINT_PREMULTIPLIED != 0,
        transform,
        geometry,
        stops: entries,
    })
}

/// The dash tail `[offset fx][count u16][0 u16][length fx × count]` at `p`
/// (the whole tail, so the count is held to it): a STROKE_PATH_DASHED's
/// last bytes, or a picture pack's dash record. Answers the offset and the
/// lengths' bytes.
pub fn parse_dashes(p: &[u8]) -> Result<(i32, &[u8]), Fault> {
    const FIXED: usize = 8;
    if p.len() < FIXED {
        return Err(Fault::BadLen);
    }
    if le::read_u16(p, 6) != 0 {
        return Err(Fault::Reserved);
    }
    let count = usize::from(le::read_u16(p, 4));
    if count < 2 || count > DASH_MAX || !count.is_multiple_of(2) {
        return Err(Fault::BadValue);
    }
    if p.len() != FIXED + count * DASH_LENGTH {
        return Err(Fault::BadLen);
    }
    let offset = le::read_i32(p, 0);
    let lengths = &p[FIXED..];
    if !coord_ok(offset)
        || lengths
            .chunks_exact(DASH_LENGTH)
            .any(|e| !(0..=PATH_COORD_MAX).contains(&le::read_i32(e, 0)))
    {
        return Err(Fault::BadGeometry);
    }
    Ok((offset, lengths))
}

/// The STROKE_PATH fields at the front of `p`: `(join, cap, width,
/// miter_limit)` once checked.
fn stroke_at(p: &[u8]) -> Result<(u8, u8, i32, u16), Fault> {
    if le::read_u16(p, off::STROKE_RESERVED) != 0 {
        return Err(Fault::Reserved);
    }
    let (join, cap) = (p[off::PATH_JOIN], p[off::PATH_CAP]);
    let miter_limit = le::read_u16(p, off::STROKE_MITER);
    if join > JOIN_BEVEL || cap > CAP_SQUARE || !(MITER_MIN..=MITER_MAX).contains(&miter_limit) {
        return Err(Fault::BadValue);
    }
    let width = le::read_i32(p, off::STROKE_WIDTH);
    if !(0..=STROKE_WIDTH_MAX).contains(&width) {
        return Err(Fault::BadGeometry);
    }
    Ok((join, cap, width, miter_limit))
}

fn transform_at(b: &[u8], at: usize) -> Result<Transform, Fault> {
    let t = Transform {
        a: le::read_i32(b, at),
        b: le::read_i32(b, at + 4),
        c: le::read_i32(b, at + 8),
        d: le::read_i32(b, at + 12),
        tx: le::read_i32(b, at + 16),
        ty: le::read_i32(b, at + 20),
    };
    if [t.a, t.b, t.c, t.d]
        .iter()
        .any(|m| m.unsigned_abs() > MATRIX_MAX as u32)
    {
        return Err(Fault::BadGeometry);
    }
    Ok(t)
}

fn sample_at(p: &[u8], filter: usize, src: usize, dst: usize) -> Result<(u8, PRect, Rect), Fault> {
    if p[filter] > FILTER_AREA {
        return Err(Fault::BadValue);
    }
    let s = prect_at(p, src);
    if s.w == 0 || s.h == 0 {
        return Err(Fault::BadGeometry);
    }
    Ok((p[filter], s, rect_at(p, dst)?))
}

/// Whether a consumer whose admitted ops include no more than `OPS` refuses
/// every record of `kind`, for the kinds whose value checks are code of
/// their own (a filter program, an arc band, a border's corner rules). With
/// `OPS` a constant this is one too, and that code is left out.
const fn refused<const OPS: u64>(kind: u8) -> bool {
    let op = match kind {
        KIND_FILTER => OP_FILTER,
        KIND_FILL_ARC_BAND => OP_ARC_BAND,
        KIND_BORDER_SIDES => OP_BORDER_SIDES,
        _ => return false,
    };
    OPS & op == 0
}

fn parse_payload<const OPS: u64>(
    kind: u8,
    current: bool,
    paint: bool,
    p: &[u8],
) -> Result<Record<'_>, Fault> {
    if refused::<OPS>(kind) {
        return Err(Fault::NotAdmitted);
    }
    Ok(match kind {
        KIND_STREAM => {
            if p[off::STREAM_RESERVED] != 0 {
                return Err(Fault::Reserved);
            }
            let s = Stream {
                width: le::read_u16(p, off::STREAM_WIDTH),
                height: le::read_u16(p, off::STREAM_HEIGHT),
                band_rows: le::read_u16(p, off::STREAM_BAND_ROWS),
                max_depth: p[off::STREAM_MAX_DEPTH],
                max_resources: le::read_u16(p, off::STREAM_MAX_RESOURCES),
                resource_bytes: le::read_u32(p, off::STREAM_RESOURCE_BYTES),
                generation: le::read_u32(p, off::STREAM_GENERATION),
            };
            if s.width == 0 || s.height == 0 {
                return Err(Fault::BadGeometry);
            }
            Record::Stream(s)
        }
        KIND_END => Record::End,
        KIND_RES_DEF => {
            if p.len() < RES_DEF_FIXED {
                return Err(Fault::BadLen);
            }
            let mut d = ResDef {
                id: le::read_u16(p, off::RES_ID),
                kind: p[off::RES_KIND],
                format: p[off::RES_FORMAT],
                total_len: le::read_u32(p, off::RES_TOTAL_LEN),
                digest: digest_at(p, off::RES_DIGEST),
                width: 0,
                height: 0,
            };
            match d.kind {
                RES_GLYPH_STRIKE => {
                    if d.format >= GLYPH_FORMAT_COUNT || d.format == GLYPH_PICTURE {
                        return Err(Fault::BadValue);
                    }
                    if p.len() != RES_DEF_FIXED {
                        return Err(Fault::BadLen);
                    }
                    if d.total_len == 0 {
                        return Err(Fault::BadResource);
                    }
                }
                RES_PATH => {
                    if d.format != PATH_FX {
                        return Err(Fault::BadValue);
                    }
                    if p.len() != RES_DEF_FIXED {
                        return Err(Fault::BadLen);
                    }
                    if (d.total_len as usize) < path::HEADER {
                        return Err(Fault::BadResource);
                    }
                }
                RES_PIXMAP => {
                    let Some(bpp) = pixmap_bytes_per_pixel(d.format) else {
                        return Err(Fault::BadValue);
                    };
                    if p.len() != RES_DEF_PIXMAP_LEN {
                        return Err(Fault::BadLen);
                    }
                    d.width = le::read_u16(p, off::RES_PIXMAP_WIDTH);
                    d.height = le::read_u16(p, off::RES_PIXMAP_HEIGHT);
                    if d.width == 0 || d.height == 0 {
                        return Err(Fault::BadGeometry);
                    }
                    let want = u64::from(d.width) * u64::from(d.height) * u64::from(bpp);
                    if u64::from(d.total_len) != want {
                        return Err(Fault::BadResource);
                    }
                }
                _ => return Err(Fault::BadValue),
            }
            Record::ResDef(d)
        }
        KIND_RES_DATA => {
            if p.len() <= RES_DATA_FIXED {
                return Err(Fault::BadLen);
            }
            Record::ResData {
                id: le::read_u16(p, off::RES_DATA_ID),
                offset: le::read_u32(p, off::RES_DATA_OFFSET),
                bytes: &p[off::RES_DATA_BYTES..],
            }
        }
        KIND_RES_DROP => Record::ResDrop {
            id: le::read_u16(p, off::RES_ID),
        },
        KIND_RES_REF => {
            let r = ResRef {
                id: le::read_u16(p, off::RES_ID),
                kind: p[off::RES_KIND],
                format: p[off::RES_FORMAT],
                selector: le::read_u32(p, off::RES_SELECTOR),
                digest: digest_at(p, off::RES_DIGEST),
            };
            let (selector_ok, format_ok) = match r.kind {
                RES_GLYPH_STRIKE => (
                    r.selector == 0,
                    r.format < GLYPH_FORMAT_COUNT && r.format != GLYPH_PICTURE,
                ),
                RES_GLYPH_PACK => (
                    r.selector >= 1 && r.selector <= u16::MAX as u32,
                    r.format < GLYPH_FORMAT_COUNT,
                ),
                RES_PATH => (r.selector == 0, r.format == PATH_FX),
                RES_PATH_PACK => (r.selector >= 1, r.format < PATH_PACK_FORMAT_COUNT),
                RES_PICTURE_PACK => (r.selector == 0, r.format == PICTURE_PPK1),
                _ => return Err(Fault::BadValue),
            };
            if !selector_ok || !format_ok {
                return Err(Fault::BadValue);
            }
            Record::ResRef(r)
        }
        KIND_FRAME => Record::Frame {
            generation: le::read_u32(p, off::FRAME_GENERATION),
            revision: le::read_u32(p, off::FRAME_REVISION),
            damage: prect_at(p, off::FRAME_DAMAGE),
        },
        KIND_BAND => Record::Band {
            y: le::read_u16(p, off::BAND_Y),
            rows: le::read_u16(p, off::BAND_ROWS),
        },
        KIND_COMMIT => Record::Commit {
            revision: le::read_u32(p, 0),
        },
        KIND_SAVE => Record::Save,
        KIND_RESTORE => Record::Restore,
        KIND_CLIP_RECT => Record::ClipRect(rect_at(p, off::RECT)?),
        KIND_CLIP_RRECT => Record::ClipRRect {
            rect: rect_at(p, off::RECT)?,
            radii: radii_at(p, off::RADII)?,
        },
        KIND_TRANSLATE => Record::Translate {
            dx: le::read_i32(p, 0),
            dy: le::read_i32(p, 4),
        },
        KIND_CURRENT_COLOR => Record::CurrentColor(colour_at(p, 0)),
        KIND_FILL_RECT => Record::FillRect {
            rect: rect_at(p, off::RECT)?,
            colour: paint_at(p, off::FILL_RECT_COLOUR, current, paint)?,
            current,
            paint,
        },
        KIND_TRANSFORM => Record::Transform(transform_at(p, 0)?),
        KIND_ALPHA => {
            if p[off::ALPHA_RESERVED] != 0 || le::read_u16(p, off::ALPHA_RESERVED + 1) != 0 {
                return Err(Fault::Reserved);
            }
            Record::Alpha(p[off::ALPHA_VALUE])
        }
        KIND_PAINT => Record::Paint(parse_paint(p, false)?),
        KIND_PALETTE => {
            if le::read_u16(p, off::PALETTE_RESERVED) != 0 {
                return Err(Fault::Reserved);
            }
            Record::Palette(le::read_u16(p, off::PALETTE_INDEX))
        }
        KIND_CLIP_PATH => {
            if p[off::CLIP_PATH_RESERVED] != 0 {
                return Err(Fault::Reserved);
            }
            let rule = p[off::CLIP_PATH_RULE];
            if rule > RULE_EVENODD {
                return Err(Fault::BadValue);
            }
            Record::ClipPath {
                path: le::read_u16(p, off::CLIP_PATH_ID),
                rule,
                transform: transform_at(p, off::CLIP_PATH_TRANSFORM)?,
            }
        }
        KIND_LAYER_BEGIN => {
            if p[off::LAYER_BLEND] != 0 || p[off::LAYER_RESERVED] != 0 {
                return Err(Fault::Reserved);
            }
            let kind = p[off::LAYER_KIND];
            if kind > LAYER_FILTER {
                return Err(Fault::BadValue);
            }
            Record::LayerBegin {
                bounds: rect_at(p, off::LAYER_BOUNDS)?,
                alpha: p[off::LAYER_ALPHA],
                kind,
            }
        }
        KIND_LAYER_END => Record::LayerEnd,
        KIND_SHADOW_RRECT => {
            if p[off::SHADOW_RESERVED] != 0 || le::read_u16(p, off::SHADOW_RESERVED + 1) != 0 {
                return Err(Fault::Reserved);
            }
            let inset = p[off::SHADOW_INSET];
            if inset > 1 {
                return Err(Fault::BadValue);
            }
            let sigma = le::read_i32(p, off::SHADOW_SIGMA);
            let spread = le::read_i32(p, off::SHADOW_SPREAD);
            if !(0..=SHADOW_SIGMA_MAX).contains(&sigma) || !coord_ok(spread) {
                return Err(Fault::BadGeometry);
            }
            Record::ShadowRRect {
                rect: rect_at(p, off::RECT)?,
                radii: radii_at(p, off::RADII)?,
                sigma,
                spread,
                colour: colour_at(p, off::SHADOW_COLOUR),
                inset: inset == 1,
            }
        }
        KIND_FILTER => Record::Filter(filter::Program::parse(p)?),
        KIND_FILL_ARC_BAND => {
            let pair = |at: usize| [le::read_i32(p, at), le::read_i32(p, at + 4)];
            let band = ArcBand {
                centre: pair(off::ARC_CENTRE),
                inner: pair(off::ARC_INNER),
                outer: pair(off::ARC_OUTER),
                from: pair(off::ARC_FROM),
                to: pair(off::ARC_TO),
                colour: paint_at(p, off::ARC_COLOUR, current, paint)?,
                current,
                paint,
            };
            if !valid_arc_band(&band) {
                return Err(Fault::BadGeometry);
            }
            Record::FillArcBand(band)
        }
        KIND_FILL_RRECT => Record::FillRRect {
            rect: rect_at(p, off::RECT)?,
            radii: radii_at(p, off::RADII)?,
            colour: paint_at(p, off::FILL_RRECT_COLOUR, current, paint)?,
            current,
            paint,
        },
        KIND_BORDER | KIND_BORDER_SIDES => {
            let mut widths = [0i32; 4];
            let mut colours = [[0u8; 4]; 4];
            for i in 0..4 {
                widths[i] = le::read_i32(p, off::BORDER_WIDTHS + 4 * i);
                if widths[i] < 0 {
                    return Err(Fault::BadGeometry);
                }
                colours[i] = paint_at(p, off::BORDER_COLOURS + 4 * i, current, paint)?;
            }
            let (rect, radii) = (rect_at(p, off::RECT)?, radii_at(p, off::RADII)?);
            if kind == KIND_BORDER {
                Record::Border {
                    rect,
                    radii,
                    widths,
                    colours,
                    current,
                    paint,
                }
            } else {
                let mut corners = [0u8; 4];
                corners.copy_from_slice(&p[off::BORDER_CORNERS..off::BORDER_CORNERS + 4]);
                if !corners.iter().all(|c| valid_corner(*c)) {
                    return Err(Fault::BadValue);
                }
                Record::BorderSides(BorderSides {
                    rect,
                    radii,
                    widths,
                    colours,
                    corners,
                    current,
                    paint,
                })
            }
        }
        KIND_PIXMAP => {
            if p[off::PIXMAP_RESERVED] != 0 {
                return Err(Fault::Reserved);
            }
            let (filter, src, dst) =
                sample_at(p, off::PIXMAP_FILTER, off::PIXMAP_SRC, off::PIXMAP_DST)?;
            Record::Pixmap {
                id: le::read_u16(p, off::PIXMAP_ID),
                filter,
                src,
                dst,
            }
        }
        KIND_GLYPHS => {
            if p.len() < GLYPHS_FIXED {
                return Err(Fault::BadLen);
            }
            let count = le::read_u16(p, off::GLYPHS_COUNT) as usize;
            if p.len() != GLYPHS_FIXED + count * GLYPH_ENTRY {
                return Err(Fault::BadLen);
            }
            Record::Glyphs(Glyphs {
                res: le::read_u16(p, off::GLYPHS_RES),
                colour: paint_at(p, off::GLYPHS_COLOUR, current, paint)?,
                current,
                paint,
                x: le::read_i32(p, off::GLYPHS_X),
                y: le::read_i32(p, off::GLYPHS_Y),
                entries: &p[off::GLYPHS_ENTRIES..],
            })
        }
        KIND_SURFACE => {
            if le::read_u16(p, off::SURFACE_RESERVED) != 0 {
                return Err(Fault::Reserved);
            }
            let (filter, src, dst) =
                sample_at(p, off::SURFACE_FILTER, off::SURFACE_SRC, off::SURFACE_DST)?;
            Record::Surface {
                input: p[off::SURFACE_INPUT],
                filter,
                src,
                dst,
            }
        }
        KIND_FILL_PATH => {
            if p[off::PATH_RESERVED] != 0 {
                return Err(Fault::Reserved);
            }
            let rule = p[off::PATH_RULE];
            if rule > RULE_EVENODD {
                return Err(Fault::BadValue);
            }
            Record::FillPath {
                path: le::read_u16(p, off::PATH_ID),
                rule,
                colour: paint_at(p, off::PATH_COLOUR, current, paint)?,
                current,
                paint,
                transform: transform_at(p, off::PATH_TRANSFORM)?,
            }
        }
        KIND_STROKE_PATH => {
            let (join, cap, width, miter_limit) = stroke_at(p)?;
            Record::StrokePath {
                path: le::read_u16(p, off::PATH_ID),
                join,
                cap,
                colour: paint_at(p, off::PATH_COLOUR, current, paint)?,
                current,
                paint,
                transform: transform_at(p, off::PATH_TRANSFORM)?,
                width,
                miter_limit,
            }
        }
        KIND_STROKE_PATH_DASHED => {
            if p.len() < STROKE_PATH_DASHED_FIXED {
                return Err(Fault::BadLen);
            }
            let (join, cap, width, miter_limit) = stroke_at(p)?;
            let colour = paint_at(p, off::PATH_COLOUR, current, paint)?;
            let transform = transform_at(p, off::PATH_TRANSFORM)?;
            let (offset, lengths) = parse_dashes(&p[off::DASH_OFFSET..])?;
            Record::StrokePathDashed(Dashed {
                path: le::read_u16(p, off::PATH_ID),
                join,
                cap,
                colour,
                current,
                paint,
                transform,
                width,
                miter_limit,
                offset,
                lengths,
            })
        }
        KIND_PICTURE => {
            if le::read_u16(p, off::PICTURE_RESERVED) != 0 {
                return Err(Fault::Reserved);
            }
            Record::Picture {
                res: le::read_u16(p, off::PICTURE_RES),
                entry: le::read_u32(p, off::PICTURE_ENTRY),
                dst: rect_at(p, off::PICTURE_DST)?,
                colour: paint_at(p, off::PICTURE_COLOUR, current, paint)?,
                current,
            }
        }
        _ => return Err(Fault::UnknownKind),
    })
}

/// Parse the record at the front of `buf`.
///
/// `capacity` is the size of the caller's carry buffer: a record whose
/// declared length cannot fit it would leave the reader waiting forever, so
/// it is refused as `Oversize` as soon as its header is readable. A fault a
/// record's header shows (an unknown kind, a flag, a wrong fixed length) is
/// answered before its payload has arrived.
pub fn parse(buf: &[u8], capacity: usize) -> Parse<'_> {
    parse_for::<OPS_ALL>(buf, capacity)
}

/// [`parse`] for a consumer that admits no ops past `OPS`: a FILTER,
/// FILL_ARC_BAND or BORDER_SIDES record whose op `OPS` leaves out faults
/// `NotAdmitted` here, as `Sequence` would fault it, and the code that
/// parses it is not linked.
pub fn parse_for<const OPS: u64>(buf: &[u8], capacity: usize) -> Parse<'_> {
    if buf.len() < HEADER {
        return Parse::NeedMore;
    }
    let kind = buf[0];
    let len = le::read_u16(buf, 2) as usize;
    match fixed_len(kind) {
        Some(want) if want != len => return Parse::Fault(Fault::BadLen),
        Some(_) => {}
        None if variable_len(kind) => {}
        None => return Parse::Fault(Fault::UnknownKind),
    }
    let flags = buf[1];
    let current = flags & FLAG_CURRENT_COLOR != 0;
    let paint = flags & FLAG_PAINT != 0;
    if flags & !(FLAG_CURRENT_COLOR | FLAG_PAINT) != 0
        || (current && paint)
        || (current && !takes_current_color(kind))
        || (paint && !takes_paint(kind))
    {
        return Parse::Fault(Fault::BadFlags);
    }
    let total = HEADER + len;
    if total > capacity {
        return Parse::Fault(Fault::Oversize);
    }
    if buf.len() < total {
        return Parse::NeedMore;
    }
    match parse_payload::<OPS>(kind, current, paint, &buf[HEADER..total]) {
        Ok(record) => Parse::Record {
            record,
            consumed: total,
        },
        Err(fault) => Parse::Fault(fault),
    }
}

/// How to drop a faulted stream's bytes: see `resync`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resync {
    /// Bytes to drop from the front of the buffer.
    pub discard: usize,
    /// Bytes of the record being skipped that have not been read yet: the
    /// reader drops that many more as they arrive before calling again.
    pub skip_more: usize,
    /// The buffer, after `discard`, starts at a STREAM record.
    pub at_stream: bool,
}

/// After a fault, skip whole records by their `len` to the next STREAM.
pub fn resync(buf: &[u8]) -> Resync {
    let mut at = 0;
    loop {
        let rest = &buf[at..];
        if rest.len() < HEADER {
            return Resync {
                discard: at,
                skip_more: 0,
                at_stream: false,
            };
        }
        if rest[0] == KIND_STREAM {
            return Resync {
                discard: at,
                skip_more: 0,
                at_stream: true,
            };
        }
        let total = HEADER + le::read_u16(rest, 2) as usize;
        if rest.len() < total {
            return Resync {
                discard: buf.len(),
                skip_more: total - rest.len(),
                at_stream: false,
            };
        }
        at += total;
    }
}

fn put_header(out: &mut [u8], kind: u8, len: usize) {
    put_flagged(out, kind, false, false, len);
}

fn put_flagged(out: &mut [u8], kind: u8, current: bool, paint: bool, len: usize) {
    out[0] = kind;
    out[1] = (if current { FLAG_CURRENT_COLOR } else { 0 }) | (if paint { FLAG_PAINT } else { 0 });
    out[2..4].copy_from_slice(&(len as u16).to_le_bytes());
}

fn put_colour(p: &mut [u8], at: usize, c: &Colour) {
    p[at..at + 4].copy_from_slice(c);
}

/// The PAINT payload of `paint` at the front of `p`, unchecked (`write`
/// checks before it calls); `p` is `PAINT_FIXED + PAINT_STOP × stops` bytes.
/// Public so a picture pack writer lays a gradient record out the same
/// way.
pub fn put_paint(p: &mut [u8], paint: &Paint<'_>) {
    p[off::PAINT_KIND] = paint.kind();
    p[off::PAINT_EXTEND] = paint.extend;
    p[off::PAINT_FLAGS] = if paint.premultiplied {
        PAINT_PREMULTIPLIED
    } else {
        0
    };
    p[off::PAINT_STOPS] = paint.count() as u8;
    put_transform(p, off::PAINT_TRANSFORM, &paint.transform);
    let g = &mut p[off::PAINT_GEOMETRY..off::PAINT_GEOMETRY + PAINT_GEOMETRY];
    g.fill(0);
    match paint.geometry {
        Geometry::Linear { x0, y0, x1, y1 } => {
            for (i, v) in [x0, y0, x1, y1].into_iter().enumerate() {
                le::put_u32(g, 4 * i, v as u32);
            }
        }
        Geometry::Radial {
            cx0,
            cy0,
            r0,
            cx1,
            cy1,
            r1,
        } => {
            for (i, v) in [cx0, cy0, r0, cx1, cy1, r1].into_iter().enumerate() {
                le::put_u32(g, 4 * i, v as u32);
            }
        }
        Geometry::Sweep { cx, cy, start, end } => {
            for (i, v) in [cx, cy, start, end].into_iter().enumerate() {
                le::put_u32(g, 4 * i, v as u32);
            }
        }
        Geometry::Pattern { res, filter, tile } => {
            le::put_u16(g, off::PATTERN_RES, res);
            g[off::PATTERN_FILTER] = filter;
            put_prect(g, off::PATTERN_TILE, &tile);
        }
    }
    p[off::PAINT_STOP_ENTRIES..].copy_from_slice(paint.stops());
}

/// The dash tail of `offset` and `lengths` at the front of `p`, unchecked;
/// `p` is `8 + lengths.len()` bytes. Public for a picture pack writer.
pub fn put_dashes(p: &mut [u8], offset: i32, lengths: &[u8]) {
    le::put_u32(p, 0, offset as u32);
    le::put_u16(p, 4, (lengths.len() / DASH_LENGTH) as u16);
    le::put_u16(p, 6, 0);
    p[8..].copy_from_slice(lengths);
}

fn put_rect(p: &mut [u8], at: usize, r: &Rect) {
    for (i, v) in [r.x, r.y, r.w, r.h].into_iter().enumerate() {
        p[at + 4 * i..at + 4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
}

fn put_radii(p: &mut [u8], at: usize, r: &Radii) {
    for (i, corner) in r.0.iter().enumerate() {
        for (j, v) in corner.iter().enumerate() {
            let o = at + 8 * i + 4 * j;
            p[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
}

fn put_prect(p: &mut [u8], at: usize, r: &PRect) {
    for (i, v) in [r.x, r.y, r.w, r.h].into_iter().enumerate() {
        p[at + 2 * i..at + 2 * i + 2].copy_from_slice(&v.to_le_bytes());
    }
}

fn put_transform(p: &mut [u8], at: usize, t: &Transform) {
    for (i, v) in [t.a, t.b, t.c, t.d, t.tx, t.ty].into_iter().enumerate() {
        le::put_u32(p, at + 4 * i, v as u32);
    }
}

/// The STROKE_PATH fields at the front of `p`.
#[allow(
    clippy::too_many_arguments,
    reason = "writes STROKE_PATH's fixed fields: one argument a field, in the order they sit in the record"
)]
fn put_stroke(
    p: &mut [u8],
    path: u16,
    join: u8,
    cap: u8,
    colour: &Colour,
    transform: &Transform,
    width: i32,
    miter_limit: u16,
) {
    le::put_u16(p, off::PATH_ID, path);
    p[off::PATH_JOIN] = join;
    p[off::PATH_CAP] = cap;
    put_colour(p, off::PATH_COLOUR, colour);
    put_transform(p, off::PATH_TRANSFORM, transform);
    le::put_u32(p, off::STROKE_WIDTH, width as u32);
    le::put_u16(p, off::STROKE_MITER, miter_limit);
}

/// The payload length `record` encodes to.
fn payload_len(record: &Record<'_>) -> usize {
    match record {
        Record::Stream(_) => STREAM_LEN,
        Record::End | Record::Save | Record::Restore => 0,
        Record::ResDef(d) if d.kind == RES_PIXMAP => RES_DEF_PIXMAP_LEN,
        Record::ResDef(_) => RES_DEF_FIXED,
        Record::ResData { bytes, .. } => RES_DATA_FIXED + bytes.len(),
        Record::ResDrop { .. } => RES_DROP_LEN,
        Record::ResRef(_) => RES_REF_LEN,
        Record::Frame { .. } => FRAME_LEN,
        Record::Band { .. } => BAND_LEN,
        Record::Commit { .. } => COMMIT_LEN,
        Record::ClipRect(_) => CLIP_RECT_LEN,
        Record::ClipRRect { .. } => CLIP_RRECT_LEN,
        Record::Translate { .. } => TRANSLATE_LEN,
        Record::FillRect { .. } => FILL_RECT_LEN,
        Record::FillRRect { .. } => FILL_RRECT_LEN,
        Record::Border { .. } => BORDER_LEN,
        Record::BorderSides(_) => BORDER_SIDES_LEN,
        Record::Pixmap { .. } => PIXMAP_LEN,
        Record::Glyphs(g) => GLYPHS_FIXED + g.entries.len(),
        Record::Surface { .. } => SURFACE_LEN,
        Record::CurrentColor(_) => CURRENT_COLOR_LEN,
        Record::Transform(_) => TRANSFORM_LEN,
        Record::Alpha(_) => ALPHA_LEN,
        Record::Paint(paint) => PAINT_FIXED + paint.stops.len(),
        Record::Palette(_) => PALETTE_LEN,
        Record::ClipPath { .. } => CLIP_PATH_LEN,
        Record::LayerBegin { .. } => LAYER_BEGIN_LEN,
        Record::LayerEnd => 0,
        Record::FillPath { .. } => FILL_PATH_LEN,
        Record::StrokePath { .. } => STROKE_PATH_LEN,
        Record::StrokePathDashed(d) => STROKE_PATH_DASHED_FIXED + d.lengths.len(),
        Record::Picture { .. } => PICTURE_LEN,
        Record::ShadowRRect { .. } => SHADOW_RRECT_LEN,
        Record::FillArcBand(_) => FILL_ARC_BAND_LEN,
        Record::Filter(program) => program.bytes().len(),
    }
}

// The value checks `parse` applies to a record's payload, on the record a
// producer is about to write. `write` refuses what these refuse and nothing
// else, so a producer never emits a record a consumer faults on without
// linking the parser. One function a kind, each
// mirroring that kind's arm of `parse_payload`: a kind added to the contract
// adds its arm to `valid` and its checks here.

/// Non-negative extents (`Fault::BadGeometry`).
const fn valid_rect(r: &Rect) -> bool {
    r.w >= 0 && r.h >= 0
}

/// No negative radius (`Fault::BadGeometry`).
fn valid_radii(radii: &Radii) -> bool {
    radii.0.iter().all(|c| c[0] >= 0 && c[1] >= 0)
}

/// A colour of zero under the current-colour flag, of zero rgb under the
/// paint flag (`Fault::Reserved`); never both flags (`Fault::BadFlags`).
const fn valid_paint(colour: &Colour, current: bool, paint: bool) -> bool {
    let rgb = colour[0] | colour[1] | colour[2];
    if current {
        !paint && (rgb | colour[3]) == 0
    } else {
        !paint || rgb == 0
    }
}

/// A coordinate within `±PATH_COORD_MAX` (`Fault::BadGeometry`).
const fn valid_coord(v: i32) -> bool {
    coord_ok(v)
}

/// What `parse_paint` accepts of a paint a producer formed: the kinds and
/// values, the stop count against the kind, the stops' order, kinds and
/// reserved fields.
fn valid_paint_record(paint: &Paint<'_>, palette_stops: bool) -> bool {
    let stops = paint.count();
    let geometry = match paint.geometry {
        Geometry::Linear { x0, y0, x1, y1 } => [x0, y0, x1, y1].iter().all(|v| valid_coord(*v)),
        Geometry::Radial {
            cx0,
            cy0,
            r0,
            cx1,
            cy1,
            r1,
        } => [cx0, cy0, r0, cx1, cy1, r1].iter().all(|v| valid_coord(*v)) && r0 >= 0 && r1 >= 0,
        Geometry::Sweep { cx, cy, .. } => valid_coord(cx) && valid_coord(cy),
        Geometry::Pattern { filter, tile, .. } => {
            filter <= FILTER_BILINEAR && tile.w != 0 && tile.h != 0
        }
    };
    let mut last = i32::MIN;
    let stops_ok = paint.iter().all(|s| {
        let ordered = s.offset >= last;
        last = s.offset;
        let rgb = s.colour[0] | s.colour[1] | s.colour[2];
        ordered
            && s.kind <= STOP_PALETTE
            && (s.kind != STOP_PALETTE || palette_stops)
            && (s.kind == STOP_PALETTE || s.index == 0)
            && (s.kind == STOP_RGBA || rgb == 0)
    });
    paint.extend <= EXTEND_REFLECT
        && stops <= usize::from(u8::MAX)
        && (paint.kind() == PAINT_PATTERN) == (stops == 0)
        && valid_transform(&paint.transform)
        && geometry
        && stops_ok
}

/// What `parse_dashes` accepts: an even count in `2..=DASH_MAX`, the
/// offset and every length within `PATH_COORD_MAX`, lengths non-negative.
fn valid_dashes(offset: i32, lengths: &[u8]) -> bool {
    let count = lengths.len() / DASH_LENGTH;
    (2..=DASH_MAX).contains(&count)
        && count.is_multiple_of(2)
        && valid_coord(offset)
        && lengths
            .chunks_exact(DASH_LENGTH)
            .all(|e| (0..=PATH_COORD_MAX).contains(&le::read_i32(e, 0)))
}

/// Every matrix entry within `MATRIX_MAX` (`Fault::BadGeometry`).
fn valid_transform(t: &Transform) -> bool {
    [t.a, t.b, t.c, t.d]
        .iter()
        .all(|m| m.unsigned_abs() <= MATRIX_MAX as u32)
}

/// A known filter, a source of some extent, a destination of non-negative
/// extent: what PIXMAP and SURFACE sample.
const fn valid_sample(filter: u8, src: &PRect, dst: &Rect) -> bool {
    filter <= FILTER_AREA && src.w != 0 && src.h != 0 && valid_rect(dst)
}

const fn valid_stream(s: &Stream) -> bool {
    s.width != 0 && s.height != 0
}

fn valid_res_def(d: &ResDef) -> bool {
    match d.kind {
        RES_GLYPH_STRIKE => {
            d.format < GLYPH_FORMAT_COUNT
                && d.format != GLYPH_PICTURE
                && d.total_len != 0
                && d.width == 0
                && d.height == 0
        }
        RES_PATH => {
            d.format == PATH_FX
                && d.total_len as usize >= path::HEADER
                && d.width == 0
                && d.height == 0
        }
        RES_PIXMAP => {
            let Some(bpp) = pixmap_bytes_per_pixel(d.format) else {
                return false;
            };
            d.width != 0
                && d.height != 0
                && u64::from(d.total_len)
                    == u64::from(d.width) * u64::from(d.height) * u64::from(bpp)
        }
        _ => false,
    }
}

/// Some bytes: a RES_DATA of none is `Fault::BadLen`. What `len` can state
/// (`RES_DATA_MAX`) is `write`'s own check on the payload.
const fn valid_res_data(bytes: &[u8]) -> bool {
    !bytes.is_empty()
}

const fn valid_res_ref(r: &ResRef) -> bool {
    match r.kind {
        RES_GLYPH_STRIKE => {
            r.selector == 0 && r.format < GLYPH_FORMAT_COUNT && r.format != GLYPH_PICTURE
        }
        RES_GLYPH_PACK => {
            r.selector >= 1 && r.selector <= u16::MAX as u32 && r.format < GLYPH_FORMAT_COUNT
        }
        RES_PATH => r.selector == 0 && r.format == PATH_FX,
        RES_PATH_PACK => r.selector >= 1 && r.format < PATH_PACK_FORMAT_COUNT,
        RES_PICTURE_PACK => r.selector == 0 && r.format == PICTURE_PPK1,
        _ => false,
    }
}

fn valid_border(
    rect: &Rect,
    radii: &Radii,
    widths: &[i32; 4],
    colours: &[Colour; 4],
    current: bool,
    paint: bool,
) -> bool {
    valid_rect(rect)
        && valid_radii(radii)
        && widths.iter().all(|w| *w >= 0)
        && colours.iter().all(|c| valid_paint(c, current, paint))
}

/// Whether `c` is a BORDER_SIDES corner byte.
pub const fn valid_corner(c: u8) -> bool {
    matches!(c, CORNER_SPLIT | CORNER_HORIZONTAL | CORNER_VERTICAL)
        || c == CORNER_SPLIT | CORNER_VERTICAL_FIRST
}

fn valid_fill_path(
    rule: u8,
    colour: &Colour,
    current: bool,
    paint: bool,
    transform: &Transform,
) -> bool {
    rule <= RULE_EVENODD && valid_paint(colour, current, paint) && valid_transform(transform)
}

#[allow(
    clippy::too_many_arguments,
    reason = "the STROKE_PATH validity rule: one argument each field a parsed record carries"
)]
fn valid_stroke_path(
    join: u8,
    cap: u8,
    colour: &Colour,
    current: bool,
    paint: bool,
    transform: &Transform,
    width: i32,
    miter_limit: u16,
) -> bool {
    join <= JOIN_BEVEL
        && cap <= CAP_SQUARE
        && (MITER_MIN..=MITER_MAX).contains(&miter_limit)
        && (0..=STROKE_WIDTH_MAX).contains(&width)
        && valid_paint(colour, current, paint)
        && valid_transform(transform)
}

/// Radii in `0..=PATH_COORD_MAX` and directions within `±PATH_COORD_MAX`,
/// neither zero (`Fault::BadGeometry`); the centre is held by placement.
fn valid_arc_band(b: &ArcBand) -> bool {
    let radius = |v: i32| (0..=PATH_COORD_MAX).contains(&v);
    let direction = |d: [i32; 2]| coord_ok(d[0]) && coord_ok(d[1]) && d != [0, 0];
    b.inner.iter().chain(&b.outer).all(|&v| radius(v)) && direction(b.from) && direction(b.to)
}

fn valid_shadow(rect: &Rect, radii: &Radii, sigma: i32, spread: i32) -> bool {
    valid_rect(rect)
        && valid_radii(radii)
        && (0..=SHADOW_SIGMA_MAX).contains(&sigma)
        && valid_coord(spread)
}

/// Whether `parse` accepts `record` as `write` lays it out: the value checks
/// of its kind. The positional and limit rules are `Sequence`'s.
pub fn valid(record: &Record<'_>) -> bool {
    valid_for::<OPS_ALL>(record)
}

/// [`valid`] for a consumer that admits no ops past `OPS`, as
/// [`parse_for`] parses for it.
pub fn valid_for<const OPS: u64>(record: &Record<'_>) -> bool {
    match record {
        Record::Stream(s) => valid_stream(s),
        Record::End | Record::Save | Record::Restore | Record::LayerEnd => true,
        Record::ResDef(d) => valid_res_def(d),
        Record::ResData { bytes, .. } => valid_res_data(bytes),
        Record::ResDrop { .. } => true,
        Record::ResRef(r) => valid_res_ref(r),
        Record::Frame { .. } | Record::Band { .. } | Record::Commit { .. } => true,
        Record::ClipRect(rect) => valid_rect(rect),
        Record::ClipRRect { rect, radii } => valid_rect(rect) && valid_radii(radii),
        Record::Translate { .. }
        | Record::CurrentColor(_)
        | Record::Alpha(_)
        | Record::Palette(_) => true,
        Record::Transform(t) => valid_transform(t),
        Record::Paint(paint) => valid_paint_record(paint, false),
        Record::ClipPath {
            rule, transform, ..
        } => *rule <= RULE_EVENODD && valid_transform(transform),
        Record::LayerBegin { bounds, kind, .. } => valid_rect(bounds) && *kind <= LAYER_FILTER,
        Record::FillRect {
            rect,
            colour,
            current,
            paint,
        } => valid_rect(rect) && valid_paint(colour, *current, *paint),
        Record::FillRRect {
            rect,
            radii,
            colour,
            current,
            paint,
        } => valid_rect(rect) && valid_radii(radii) && valid_paint(colour, *current, *paint),
        Record::Border {
            rect,
            radii,
            widths,
            colours,
            current,
            paint,
        } => valid_border(rect, radii, widths, colours, *current, *paint),
        Record::BorderSides(b) => {
            !refused::<OPS>(KIND_BORDER_SIDES)
                && valid_border(&b.rect, &b.radii, &b.widths, &b.colours, b.current, b.paint)
                && b.corners.iter().all(|c| valid_corner(*c))
        }
        Record::Pixmap {
            filter, src, dst, ..
        } => valid_sample(*filter, src, dst),
        Record::Glyphs(g) => valid_paint(&g.colour, g.current, g.paint),
        Record::Surface {
            filter, src, dst, ..
        } => valid_sample(*filter, src, dst),
        Record::FillPath {
            rule,
            colour,
            current,
            paint,
            transform,
            ..
        } => valid_fill_path(*rule, colour, *current, *paint, transform),
        Record::StrokePath {
            join,
            cap,
            colour,
            current,
            paint,
            transform,
            width,
            miter_limit,
            ..
        } => valid_stroke_path(
            *join,
            *cap,
            colour,
            *current,
            *paint,
            transform,
            *width,
            *miter_limit,
        ),
        Record::StrokePathDashed(d) => {
            valid_stroke_path(
                d.join,
                d.cap,
                &d.colour,
                d.current,
                d.paint,
                &d.transform,
                d.width,
                d.miter_limit,
            ) && valid_dashes(d.offset, d.lengths)
        }
        Record::Picture {
            dst,
            colour,
            current,
            ..
        } => valid_rect(dst) && valid_paint(colour, *current, false),
        Record::ShadowRRect {
            rect,
            radii,
            sigma,
            spread,
            ..
        } => valid_shadow(rect, radii, *sigma, *spread),
        Record::FillArcBand(b) => {
            !refused::<OPS>(KIND_FILL_ARC_BAND)
                && valid_arc_band(b)
                && valid_paint(&b.colour, b.current, b.paint)
        }
        // A `Program` is made only by `Program::parse`: it is valid.
        Record::Filter(_) => !refused::<OPS>(KIND_FILTER),
    }
}

/// Write `record` at the front of `out`, returning its length.
///
/// `None` when `out` is too small or the record is one `parse` refuses (a
/// negative extent, an unallocated format, a payload past what `len` can
/// state; [`valid`]); `out` is then untouched. The checks are the parser's
/// values, held equal to it by test, so a producer links none of `parse`.
pub fn write(out: &mut [u8], record: &Record<'_>) -> Option<usize> {
    write_for::<OPS_ALL>(out, record)
}

/// [`write`] for a producer whose consumer admits no ops past `OPS`: a
/// record [`valid_for`] refuses is `None`, and the code that writes it is
/// not linked.
pub fn write_for<const OPS: u64>(out: &mut [u8], record: &Record<'_>) -> Option<usize> {
    let len = payload_len(record);
    if len > u16::MAX as usize || !valid_for::<OPS>(record) {
        return None;
    }
    let total = HEADER + len;
    let out = out.get_mut(..total)?;
    out.fill(0);
    let (head, p) = out.split_at_mut(HEADER);
    match record {
        Record::Stream(s) => {
            put_header(head, KIND_STREAM, len);
            le::put_u16(p, off::STREAM_WIDTH, s.width);
            le::put_u16(p, off::STREAM_HEIGHT, s.height);
            le::put_u16(p, off::STREAM_BAND_ROWS, s.band_rows);
            p[off::STREAM_MAX_DEPTH] = s.max_depth;
            le::put_u16(p, off::STREAM_MAX_RESOURCES, s.max_resources);
            le::put_u32(p, off::STREAM_RESOURCE_BYTES, s.resource_bytes);
            le::put_u32(p, off::STREAM_GENERATION, s.generation);
        }
        Record::End => put_header(head, KIND_END, len),
        Record::ResDef(d) => {
            put_header(head, KIND_RES_DEF, len);
            le::put_u16(p, off::RES_ID, d.id);
            p[off::RES_KIND] = d.kind;
            p[off::RES_FORMAT] = d.format;
            le::put_u32(p, off::RES_TOTAL_LEN, d.total_len);
            p[off::RES_DIGEST..off::RES_DIGEST + 32].copy_from_slice(&d.digest);
            if d.kind == RES_PIXMAP {
                le::put_u16(p, off::RES_PIXMAP_WIDTH, d.width);
                le::put_u16(p, off::RES_PIXMAP_HEIGHT, d.height);
            }
        }
        Record::ResData { id, offset, bytes } => {
            put_header(head, KIND_RES_DATA, len);
            le::put_u16(p, off::RES_DATA_ID, *id);
            le::put_u32(p, off::RES_DATA_OFFSET, *offset);
            p[off::RES_DATA_BYTES..].copy_from_slice(bytes);
        }
        Record::ResDrop { id } => {
            put_header(head, KIND_RES_DROP, len);
            le::put_u16(p, off::RES_ID, *id);
        }
        Record::ResRef(r) => {
            put_header(head, KIND_RES_REF, len);
            le::put_u16(p, off::RES_ID, r.id);
            p[off::RES_KIND] = r.kind;
            p[off::RES_FORMAT] = r.format;
            le::put_u32(p, off::RES_SELECTOR, r.selector);
            p[off::RES_DIGEST..off::RES_DIGEST + 32].copy_from_slice(&r.digest);
        }
        Record::Frame {
            generation,
            revision,
            damage,
        } => {
            put_header(head, KIND_FRAME, len);
            le::put_u32(p, off::FRAME_GENERATION, *generation);
            le::put_u32(p, off::FRAME_REVISION, *revision);
            put_prect(p, off::FRAME_DAMAGE, damage);
        }
        Record::Band { y, rows } => {
            put_header(head, KIND_BAND, len);
            le::put_u16(p, off::BAND_Y, *y);
            le::put_u16(p, off::BAND_ROWS, *rows);
        }
        Record::Commit { revision } => {
            put_header(head, KIND_COMMIT, len);
            le::put_u32(p, 0, *revision);
        }
        Record::Save => put_header(head, KIND_SAVE, len),
        Record::Restore => put_header(head, KIND_RESTORE, len),
        Record::ClipRect(rect) => {
            put_header(head, KIND_CLIP_RECT, len);
            put_rect(p, off::RECT, rect);
        }
        Record::ClipRRect { rect, radii } => {
            put_header(head, KIND_CLIP_RRECT, len);
            put_rect(p, off::RECT, rect);
            put_radii(p, off::RADII, radii);
        }
        Record::Translate { dx, dy } => {
            put_header(head, KIND_TRANSLATE, len);
            le::put_u32(p, 0, *dx as u32);
            le::put_u32(p, 4, *dy as u32);
        }
        Record::CurrentColor(colour) => {
            put_header(head, KIND_CURRENT_COLOR, len);
            p.copy_from_slice(colour);
        }
        Record::Transform(t) => {
            put_header(head, KIND_TRANSFORM, len);
            put_transform(p, 0, t);
        }
        Record::Alpha(alpha) => {
            put_header(head, KIND_ALPHA, len);
            p[off::ALPHA_VALUE] = *alpha;
        }
        Record::Paint(paint) => {
            put_header(head, KIND_PAINT, len);
            put_paint(p, paint);
        }
        Record::Palette(index) => {
            put_header(head, KIND_PALETTE, len);
            le::put_u16(p, off::PALETTE_INDEX, *index);
        }
        Record::ClipPath {
            path,
            rule,
            transform,
        } => {
            put_header(head, KIND_CLIP_PATH, len);
            le::put_u16(p, off::CLIP_PATH_ID, *path);
            p[off::CLIP_PATH_RULE] = *rule;
            put_transform(p, off::CLIP_PATH_TRANSFORM, transform);
        }
        Record::LayerBegin {
            bounds,
            alpha,
            kind,
        } => {
            put_header(head, KIND_LAYER_BEGIN, len);
            put_rect(p, off::LAYER_BOUNDS, bounds);
            p[off::LAYER_ALPHA] = *alpha;
            p[off::LAYER_KIND] = *kind;
        }
        Record::LayerEnd => put_header(head, KIND_LAYER_END, len),
        Record::FillRect {
            rect,
            colour,
            current,
            paint,
        } => {
            put_flagged(head, KIND_FILL_RECT, *current, *paint, len);
            put_rect(p, off::RECT, rect);
            p[off::FILL_RECT_COLOUR..].copy_from_slice(colour);
        }
        Record::FillRRect {
            rect,
            radii,
            colour,
            current,
            paint,
        } => {
            put_flagged(head, KIND_FILL_RRECT, *current, *paint, len);
            put_rect(p, off::RECT, rect);
            put_radii(p, off::RADII, radii);
            p[off::FILL_RRECT_COLOUR..].copy_from_slice(colour);
        }
        Record::Border {
            rect,
            radii,
            widths,
            colours,
            current,
            paint,
        } => {
            put_flagged(head, KIND_BORDER, *current, *paint, len);
            put_rect(p, off::RECT, rect);
            put_radii(p, off::RADII, radii);
            for i in 0..4 {
                le::put_u32(p, off::BORDER_WIDTHS + 4 * i, widths[i] as u32);
                let c = off::BORDER_COLOURS + 4 * i;
                p[c..c + 4].copy_from_slice(&colours[i]);
            }
        }
        Record::BorderSides(b) if !refused::<OPS>(KIND_BORDER_SIDES) => {
            put_flagged(head, KIND_BORDER_SIDES, b.current, b.paint, len);
            put_rect(p, off::RECT, &b.rect);
            put_radii(p, off::RADII, &b.radii);
            for i in 0..4 {
                le::put_u32(p, off::BORDER_WIDTHS + 4 * i, b.widths[i] as u32);
                let c = off::BORDER_COLOURS + 4 * i;
                p[c..c + 4].copy_from_slice(&b.colours[i]);
            }
            p[off::BORDER_CORNERS..off::BORDER_CORNERS + 4].copy_from_slice(&b.corners);
        }
        Record::Pixmap {
            id,
            filter,
            src,
            dst,
        } => {
            put_header(head, KIND_PIXMAP, len);
            le::put_u16(p, off::PIXMAP_ID, *id);
            p[off::PIXMAP_FILTER] = *filter;
            put_prect(p, off::PIXMAP_SRC, src);
            put_rect(p, off::PIXMAP_DST, dst);
        }
        Record::Glyphs(g) => {
            put_flagged(head, KIND_GLYPHS, g.current, g.paint, len);
            le::put_u16(p, off::GLYPHS_RES, g.res);
            le::put_u16(p, off::GLYPHS_COUNT, g.count() as u16);
            p[off::GLYPHS_COLOUR..off::GLYPHS_COLOUR + 4].copy_from_slice(&g.colour);
            le::put_u32(p, off::GLYPHS_X, g.x as u32);
            le::put_u32(p, off::GLYPHS_Y, g.y as u32);
            p[off::GLYPHS_ENTRIES..].copy_from_slice(g.entries);
        }
        Record::Surface {
            input,
            filter,
            src,
            dst,
        } => {
            put_header(head, KIND_SURFACE, len);
            p[off::SURFACE_INPUT] = *input;
            p[off::SURFACE_FILTER] = *filter;
            put_prect(p, off::SURFACE_SRC, src);
            put_rect(p, off::SURFACE_DST, dst);
        }
        Record::FillPath {
            path,
            rule,
            colour,
            current,
            paint,
            transform,
        } => {
            put_flagged(head, KIND_FILL_PATH, *current, *paint, len);
            le::put_u16(p, off::PATH_ID, *path);
            p[off::PATH_RULE] = *rule;
            p[off::PATH_COLOUR..off::PATH_COLOUR + 4].copy_from_slice(colour);
            put_transform(p, off::PATH_TRANSFORM, transform);
        }
        Record::StrokePath {
            path,
            join,
            cap,
            colour,
            current,
            paint,
            transform,
            width,
            miter_limit,
        } => {
            put_flagged(head, KIND_STROKE_PATH, *current, *paint, len);
            put_stroke(
                p,
                *path,
                *join,
                *cap,
                colour,
                transform,
                *width,
                *miter_limit,
            );
        }
        Record::StrokePathDashed(d) => {
            put_flagged(head, KIND_STROKE_PATH_DASHED, d.current, d.paint, len);
            put_stroke(
                p,
                d.path,
                d.join,
                d.cap,
                &d.colour,
                &d.transform,
                d.width,
                d.miter_limit,
            );
            put_dashes(&mut p[off::DASH_OFFSET..], d.offset, d.lengths);
        }
        Record::Picture {
            res,
            entry,
            dst,
            colour,
            current,
        } => {
            put_flagged(head, KIND_PICTURE, *current, false, len);
            le::put_u16(p, off::PICTURE_RES, *res);
            le::put_u32(p, off::PICTURE_ENTRY, *entry);
            put_rect(p, off::PICTURE_DST, dst);
            put_colour(p, off::PICTURE_COLOUR, colour);
        }
        Record::ShadowRRect {
            rect,
            radii,
            sigma,
            spread,
            colour,
            inset,
        } => {
            put_header(head, KIND_SHADOW_RRECT, len);
            put_rect(p, off::RECT, rect);
            put_radii(p, off::RADII, radii);
            le::put_u32(p, off::SHADOW_SIGMA, *sigma as u32);
            le::put_u32(p, off::SHADOW_SPREAD, *spread as u32);
            put_colour(p, off::SHADOW_COLOUR, colour);
            p[off::SHADOW_INSET] = u8::from(*inset);
        }
        Record::FillArcBand(b) if !refused::<OPS>(KIND_FILL_ARC_BAND) => {
            put_flagged(head, KIND_FILL_ARC_BAND, b.current, b.paint, len);
            for (at, pair) in [
                (off::ARC_CENTRE, b.centre),
                (off::ARC_INNER, b.inner),
                (off::ARC_OUTER, b.outer),
                (off::ARC_FROM, b.from),
                (off::ARC_TO, b.to),
            ] {
                le::put_u32(p, at, pair[0] as u32);
                le::put_u32(p, at + 4, pair[1] as u32);
            }
            put_colour(p, off::ARC_COLOUR, &b.colour);
        }
        Record::Filter(program) if !refused::<OPS>(KIND_FILTER) => {
            put_header(head, KIND_FILTER, len);
            p.copy_from_slice(program.bytes());
        }
        // Refused by `valid_for` above.
        Record::BorderSides(_) | Record::FillArcBand(_) | Record::Filter(_) => return None,
    }
    Some(total)
}

/// Write just a RES_DATA record's header and fixed fields
/// (`HEADER + RES_DATA_FIXED` bytes), for a producer that sends them and
/// the `len` resource bytes as separate writes of one record. The two
/// writes go to the channel back to back. `None` when `out` is too small
/// or `len` is 0 or past `RES_DATA_MAX`.
pub fn write_res_data_header(out: &mut [u8], id: u16, offset: u32, len: usize) -> Option<usize> {
    if len == 0 || len > RES_DATA_MAX {
        return None;
    }
    let total = HEADER + RES_DATA_FIXED;
    let out = out.get_mut(..total)?;
    put_header(out, KIND_RES_DATA, RES_DATA_FIXED + len);
    le::put_u16(out, HEADER + off::RES_DATA_ID, id);
    le::put_u32(out, HEADER + off::RES_DATA_OFFSET, offset);
    Some(total)
}

/// What a consumer takes: its `video.draw` facts and the storage it built
/// its `Sequence` over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// `OP_*` bits of the operations it draws.
    pub ops: u64,
    /// A bit per `PIXMAP_*` format byte it takes.
    pub pixmap_formats: u8,
    /// A bit per `GLYPH_*` format byte it takes.
    pub glyph_formats: u8,
    /// The largest surface it draws.
    pub max_width: u16,
    pub max_height: u16,
    pub max_depth: u8,
    pub max_resources: u16,
    pub resource_bytes: u32,
    /// The largest frame it retains, FRAME through COMMIT, resource records
    /// excluded; 0 when it retains nothing, which requires a banded stream.
    pub frame_bytes: u32,
    /// The tallest band it takes when it retains nothing.
    pub band_rows: u16,
    /// It replays retained records, so every frame's damage must be the
    /// whole surface.
    pub damage_full: bool,
    /// Raster inputs a SURFACE may name.
    pub surfaces: u8,
    /// The most commands, and flattened segments (`edges`), of a path it
    /// draws; at most `PATH_COMMANDS_MAX` and `PATH_EDGES_MAX`.
    pub path_commands: u32,
    pub path_edges: u32,
    /// Groups open at once (every LAYER_BEGIN kind together).
    pub layer_depth: u8,
    /// Masks live at once; at most `layer_depth`.
    pub mask_depth: u8,
    /// Clip paths live at once, counting a CLIP_RECT or PICTURE under a
    /// non-translation matrix and a drawn pack's own clips.
    pub clip_paths: u8,
    /// The most stops of one PAINT or pack gradient; at least 16 when any
    /// gradient op is admitted.
    pub gradient_stops: u8,
    /// The farthest, in whole pixels, a filter program reads (its reach);
    /// every band-sized buffer is the band widened by this on every side.
    pub filter_reach: u16,
    /// Result slots a filter program writes; at most
    /// `filter::RESULTS_MAX`.
    pub filter_results: u8,
}

/// One resource slot of a `Sequence`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resource {
    state: ResourceState,
    kind: u8,
    format: u8,
    referenced: bool,
    dropped: bool,
    named: bool,
    width: u16,
    height: u16,
    total_len: u32,
    received: u32,
    selector: u32,
    glyphs: u32,
    depth: u8,
    clips: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResourceState {
    Free,
    /// Defined; RES_DATA still arriving.
    Filling,
    /// Every byte has arrived, or the resource is a reference: the caller
    /// owes `Sequence::resolve`.
    Unresolved,
    Usable,
}

impl Resource {
    /// An empty slot, to build the table a `Sequence` borrows.
    pub const FREE: Resource = Resource {
        state: ResourceState::Free,
        kind: 0,
        format: 0,
        referenced: false,
        dropped: false,
        named: false,
        width: 0,
        height: 0,
        total_len: 0,
        received: 0,
        selector: 0,
        glyphs: 0,
        depth: 0,
        clips: 0,
    };

    /// `RES_*`.
    pub const fn kind(&self) -> u8 {
        self.kind
    }

    pub const fn format(&self) -> u8 {
        self.format
    }

    /// Named by RES_REF: its bytes are the consumer's own.
    pub const fn is_referenced(&self) -> bool {
        self.referenced
    }

    /// May be drawn with.
    pub const fn is_usable(&self) -> bool {
        matches!(self.state, ResourceState::Usable)
    }

    /// A pixmap's extent.
    pub const fn extent(&self) -> (u16, u16) {
        (self.width, self.height)
    }

    /// A defined resource's length in bytes.
    pub const fn total_len(&self) -> u32 {
        self.total_len
    }

    /// A referenced pack's strike, by ppem.
    pub const fn selector(&self) -> u32 {
        self.selector
    }

    /// A picture pack, or a glyph pack of format GLYPH_PICTURE: drawn
    /// through a picture pack's layers.
    pub const fn is_pictures(&self) -> bool {
        self.kind == RES_PICTURE_PACK
            || (self.kind == RES_GLYPH_PACK && self.format == GLYPH_PICTURE)
    }

    /// Glyphs in a usable strike or colour glyphs in a usable picture glyph
    /// pack.
    pub const fn glyphs(&self) -> u32 {
        self.glyphs
    }

    /// Entries in a usable picture pack.
    pub const fn entries(&self) -> u32 {
        self.glyphs
    }

    /// The deepest group nesting of any entry of a usable picture pack.
    pub const fn depth(&self) -> u8 {
        self.depth
    }

    /// The most clip layers live at once in any entry of a usable picture
    /// pack.
    pub const fn clips(&self) -> u8 {
        self.clips
    }
}

/// What a `Sequence` keeps of the state's paint: enough to compose its
/// chain and count its stops; the consumer keeps the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaintState {
    /// `PAINT_*`.
    pub kind: u8,
    pub stops: u8,
    /// The paint's own transform.
    pub transform: Transform,
}

/// What a stack level was pushed by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    Save,
    /// A LAYER_BEGIN of kind LAYER_GROUP; `masked` when it takes the mask
    /// of the group that ended just before it.
    Group {
        masked: bool,
    },
    /// A LAYER_BEGIN of a mask kind.
    Mask,
    /// A LAYER_BEGIN of kind LAYER_FILTER.
    Filter,
}

/// One saved paint state of a `Sequence`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Saved {
    matrix: Transform,
    rounded_clips: u8,
    clip_paths: u8,
    alpha: u8,
    palette: u16,
    paint: Option<PaintState>,
    level: Level,
}

impl Saved {
    /// An empty slot, to build the stack a `Sequence` borrows.
    pub const EMPTY: Saved = Saved {
        matrix: Transform::IDENTITY,
        rounded_clips: 0,
        clip_paths: 0,
        alpha: 255,
        palette: 0,
        paint: None,
        level: Level::Save,
    };
}

/// What `Sequence::admit` learned about an admitted record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admitted {
    /// Nothing the caller must act on beyond the record itself.
    Record,
    /// A stream opened: every resource and all state of the last are
    /// released.
    Stream,
    /// The last byte of resource `id` arrived. The caller checks the
    /// bytes' SHA-256 against the definition's digest (and that a strike
    /// parses) and answers with `Sequence::resolve`.
    ResourceComplete { id: u16 },
    /// Resource `id` names bytes the consumer holds. The caller finds them
    /// by digest and answers with `Sequence::resolve`.
    ResourceReferenced { id: u16 },
    /// A PICTURE of entry `entry` of picture pack `id` was admitted. The
    /// caller reads the entry's view box and answers with
    /// `Sequence::place_picture`, which holds its transform to the bounds.
    Picture { id: u16, entry: u32 },
    /// A STROKE_PATH_DASHED of path `id` was admitted. The caller counts
    /// the dashes it cuts (one measurement walk over the path's full
    /// flattening, stopping at `path_edges` + 1) and answers with
    /// `Sequence::dashed`.
    Dashed { id: u16 },
    /// A frame committed. Dropped resources the frame does not name are
    /// released: `Sequence::resource` answers `None` for them.
    Commit,
    /// The stream closed.
    End,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Position {
    /// No stream is open, or the stream faulted.
    Closed,
    /// A stream is open, between frames.
    Open,
    /// Inside a frame; in a banded stream, before its first band.
    Frame,
    /// Inside a band.
    Band,
}

/// The stream rules, enforced: positions, limits and byte accounting. A
/// consumer admits every parsed record through one of these, built over a
/// resource table and a paint-state stack it owns; after a fault only a
/// STREAM is admitted.
///
/// `OPS` bounds the ops it admits at compile time (`with_ops`): an op
/// outside it is refused whatever `Limits::ops` says, and the code that
/// checks the op's records is left out.
#[derive(Debug)]
pub struct Sequence<'t, const OPS: u64 = OPS_ALL> {
    limits: Limits,
    resources: &'t mut [Resource],
    stack: &'t mut [Saved],
    at: Position,
    stream: Stream,
    last_revision: Option<u32>,
    frame_revision: u32,
    damage: PRect,
    frame_used: u32,
    band_floor: u32,
    live_bytes: u32,
    depth: usize,
    matrix: Transform,
    rounded_clips: u8,
    clip_paths: u8,
    alpha: u8,
    palette: u16,
    paint: Option<PaintState>,
    /// Groups open.
    groups: u8,
    /// Masks live: from a mask group's LAYER_BEGIN to the LAYER_END of the
    /// group that takes it.
    masks: u8,
    /// A mask group just ended: the next record is its LAYER_BEGIN.
    mask_pending: bool,
    /// A FILTER was admitted: the next record is its LAYER_BEGIN.
    filter_pending: bool,
    /// A filter group is open.
    filtering: bool,
}

const NO_STREAM: Stream = Stream {
    width: 0,
    height: 0,
    band_rows: 0,
    max_depth: 0,
    max_resources: 0,
    resource_bytes: 0,
    generation: 0,
};

fn fx_sum(a: i64, b: i64) -> Result<i32, Fault> {
    i32::try_from(a + b).map_err(|_| Fault::FxOverflow)
}

/// The transform a PICTURE maps its entry's view box `view_box` onto `dst`
/// by (see PICTURES): `BadGeometry` for an empty view box or a scale past
/// `MATRIX_MAX`, `FxOverflow` for a translation past i32. The placement
/// bound, which takes the paint state's matrix in, is
/// `Sequence::place_picture`'s.
pub fn picture_transform(view_box: &Rect, dst: &Rect) -> Result<Transform, Fault> {
    if view_box.w <= 0 || view_box.h <= 0 {
        return Err(Fault::BadGeometry);
    }
    let a = (i64::from(dst.w) << 16) / i64::from(view_box.w);
    let d = (i64::from(dst.h) << 16) / i64::from(view_box.h);
    if a.unsigned_abs() > MATRIX_MAX as u64 || d.unsigned_abs() > MATRIX_MAX as u64 {
        return Err(Fault::BadGeometry);
    }
    let tx = i64::from(dst.x) - ((a * i64::from(view_box.x)) >> 16);
    let ty = i64::from(dst.y) - ((d * i64::from(view_box.y)) >> 16);
    Ok(Transform {
        a: a as i32,
        b: 0,
        c: 0,
        d: d as i32,
        tx: i32::try_from(tx).map_err(|_| Fault::FxOverflow)?,
        ty: i32::try_from(ty).map_err(|_| Fault::FxOverflow)?,
    })
}

impl<'t> Sequence<'t> {
    /// Rules for a consumer with `limits`, over its resource table and
    /// paint-state stack. `limits.max_resources` and `limits.max_depth` are
    /// lowered to what the two slices hold.
    pub fn new(limits: Limits, resources: &'t mut [Resource], stack: &'t mut [Saved]) -> Self {
        Self::with_ops(limits, resources, stack)
    }
}

impl<'t, const OPS: u64> Sequence<'t, OPS> {
    /// [`Sequence::new`] for a consumer that admits no ops past `OPS`;
    /// `limits.ops` is lowered to them.
    pub fn with_ops(
        mut limits: Limits,
        resources: &'t mut [Resource],
        stack: &'t mut [Saved],
    ) -> Self {
        limits.ops &= OPS;
        limits.max_resources = limits
            .max_resources
            .min(resources.len().min(u16::MAX as usize) as u16);
        limits.max_depth = limits
            .max_depth
            .min(stack.len().min(u8::MAX as usize) as u8);
        limits.path_commands = limits.path_commands.min(PATH_COMMANDS_MAX);
        limits.path_edges = limits.path_edges.min(PATH_EDGES_MAX);
        resources.fill(Resource::FREE);
        Self {
            limits,
            resources,
            stack,
            at: Position::Closed,
            stream: NO_STREAM,
            last_revision: None,
            frame_revision: 0,
            damage: PRect {
                x: 0,
                y: 0,
                w: 0,
                h: 0,
            },
            frame_used: 0,
            band_floor: 0,
            live_bytes: 0,
            depth: 0,
            matrix: Transform::IDENTITY,
            rounded_clips: 0,
            clip_paths: 0,
            alpha: 255,
            palette: 0,
            paint: None,
            groups: 0,
            masks: 0,
            mask_pending: false,
            filter_pending: false,
            filtering: false,
        }
    }

    /// The limits in force.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Whether a stream is open.
    pub fn is_open(&self) -> bool {
        self.at != Position::Closed
    }

    /// Whether a frame is in progress.
    pub fn in_frame(&self) -> bool {
        matches!(self.at, Position::Frame | Position::Band)
    }

    /// The open stream's description.
    pub fn stream(&self) -> Option<&Stream> {
        if self.is_open() {
            Some(&self.stream)
        } else {
            None
        }
    }

    /// The frame in progress: its damage.
    pub fn damage(&self) -> Option<PRect> {
        if self.in_frame() {
            Some(self.damage)
        } else {
            None
        }
    }

    /// The current translation, fx: the matrix's.
    pub fn translation(&self) -> (i32, i32) {
        (self.matrix.tx, self.matrix.ty)
    }

    /// The state's matrix M.
    pub fn matrix(&self) -> &Transform {
        &self.matrix
    }

    /// The state's alpha.
    pub fn alpha(&self) -> u8 {
        self.alpha
    }

    /// The state's palette index.
    pub fn palette(&self) -> u16 {
        self.palette
    }

    /// The state's paint, if one is set.
    pub fn paint_state(&self) -> Option<&PaintState> {
        self.paint.as_ref()
    }

    /// Groups open.
    pub fn groups(&self) -> u8 {
        self.groups
    }

    /// Clip paths live.
    pub fn clip_paths(&self) -> u8 {
        self.clip_paths
    }

    /// Live resource `id`.
    pub fn resource(&self, id: u16) -> Option<&Resource> {
        self.resources
            .get(id as usize)
            .filter(|r| r.state != ResourceState::Free)
    }

    /// Bytes of live defined resources.
    pub fn resource_bytes(&self) -> u32 {
        self.live_bytes
    }

    /// The caller's verdict on a resource `admit` reported complete or
    /// referenced. `Some(glyphs)`: its bytes are the ones its digest names
    /// (and a strike parses), with `glyphs` entries in the strike drawn
    /// from, 0 for a pixmap. `None`: they are not, or the reference could
    /// not be resolved, which faults the stream.
    pub fn resolve(&mut self, id: u16, verdict: Option<u32>) -> Result<(), Fault> {
        let result = match (self.resources.get_mut(id as usize), verdict) {
            (Some(r), Some(glyphs))
                if r.state == ResourceState::Unresolved
                    && r.kind != RES_PATH
                    && r.kind != RES_PATH_PACK
                    && !r.is_pictures() =>
            {
                r.state = ResourceState::Usable;
                r.glyphs = glyphs;
                Ok(())
            }
            _ => Err(Fault::ResourceUnusable),
        };
        if result.is_err() {
            self.at = Position::Closed;
        }
        result
    }

    /// The caller's verdict on a path resource `admit` reported complete
    /// or referenced: `Some(header)` when its bytes are the ones its digest
    /// names and form a valid path (`path::Path::check`), `None` when they
    /// do not or the reference could not be resolved (for a PATH_PACK of
    /// format `PATH_PACK_PICTURE` or `PATH_PACK_GLYPHS`, when the bytes are
    /// not such a pack with a `path` section). A path past the consumer's
    /// `path_commands` or `path_edges` faults `ResourceLimit`.
    pub fn resolve_path(&mut self, id: u16, header: Option<path::Header>) -> Result<(), Fault> {
        let limits = self.limits;
        let result = match (self.resources.get_mut(id as usize), header) {
            (Some(r), Some(h))
                if r.state == ResourceState::Unresolved
                    && (r.kind == RES_PATH || r.kind == RES_PATH_PACK) =>
            {
                if h.commands > limits.path_commands || h.edges > limits.path_edges {
                    Err(Fault::ResourceLimit)
                } else {
                    r.state = ResourceState::Usable;
                    Ok(())
                }
            }
            _ => Err(Fault::ResourceUnusable),
        };
        if result.is_err() {
            self.at = Position::Closed;
        }
        result
    }

    /// The caller's verdict on a picture pack `admit` reported referenced:
    /// `Some(summary)` when bytes it holds hash to the reference's digest
    /// and `picture_pack::Pack::parse` passes them, `None` when not. A pack
    /// with a path past the consumer's `path_commands` or `path_edges`, or
    /// deeper, with more live clips or with more stops of a gradient than
    /// its `layer_depth`, `clip_paths` or `gradient_stops`, faults
    /// `ResourceLimit`; one whose flags need an operation the consumer
    /// lacks (strokes without `stroke_path`, gradients without the op of
    /// each kind, groups without `layer`, clips without `clip_path`, dashes
    /// without `dash`, palettes without `palette`, an unallocated flag)
    /// faults `NotAdmitted`. For a glyph pack of format GLYPH_PICTURE the
    /// summary is of its picture pack with `entries` its colour glyphs
    /// (`cglf`), and the caller has checked its scale against MATRIX_MAX.
    pub fn resolve_picture(
        &mut self,
        id: u16,
        summary: Option<picture_pack::Summary>,
    ) -> Result<(), Fault> {
        let limits = self.limits;
        let result = match (self.resources.get_mut(id as usize), summary) {
            (Some(r), Some(s)) if r.state == ResourceState::Unresolved && r.is_pictures() => {
                match pack_admission(&limits, &s) {
                    Ok(()) => {
                        r.state = ResourceState::Usable;
                        r.glyphs = s.entries;
                        r.depth = s.depth;
                        r.clips = s.clips;
                        Ok(())
                    }
                    Err(f) => Err(f),
                }
            }
            _ => Err(Fault::ResourceUnusable),
        };
        if result.is_err() {
            self.at = Position::Closed;
        }
        result
    }

    /// The caller's answer to `Admitted::Picture`: the view box of the
    /// entry the PICTURE names, read from the pack (`None` when it could
    /// not be). The transform it gives onto `dst` (`picture_transform`),
    /// composed onto the state's matrix, must be within `MATRIX_MAX` and
    /// `PLACE_MAX`.
    pub fn place_picture(&mut self, dst: &Rect, view_box: Option<Rect>) -> Result<(), Fault> {
        let result = match view_box {
            Some(vb) => picture_transform(&vb, dst).and_then(|t| self.placement(&t).map(|_| ())),
            None => Err(Fault::ResourceUnusable),
        };
        if result.is_err() {
            self.at = Position::Closed;
        }
        result
    }

    /// The caller's answer to `Admitted::Dashed`: the dashes the record
    /// cuts over the path's full flattening (the walk stops at
    /// `path_edges` + 1, so a count past the limit needs no exact figure).
    /// More than `path_edges` faults `DashLimit`.
    pub fn dashed(&mut self, count: u32) -> Result<(), Fault> {
        if count > self.limits.path_edges {
            self.at = Position::Closed;
            return Err(Fault::DashLimit);
        }
        Ok(())
    }

    /// Admit a record `parse` returned, with the bytes it occupied
    /// (`consumed`), or refuse it. A refusal closes the stream.
    pub fn admit(&mut self, record: &Record<'_>, consumed: usize) -> Result<Admitted, Fault> {
        let result = self.check(record, consumed);
        if result.is_err() {
            self.at = Position::Closed;
        }
        result
    }

    fn reset_state(&mut self) {
        self.depth = 0;
        self.matrix = Transform::IDENTITY;
        self.rounded_clips = 0;
        self.clip_paths = 0;
        self.alpha = 255;
        self.palette = 0;
        self.paint = None;
        self.groups = 0;
        self.masks = 0;
        self.mask_pending = false;
        self.filter_pending = false;
        self.filtering = false;
    }

    #[inline(always)]
    fn op(&self, bit: u64) -> Result<(), Fault> {
        if OPS & bit == 0 || self.limits.ops & bit == 0 {
            return Err(Fault::NotAdmitted);
        }
        Ok(())
    }

    /// A paint-state or drawing record is in position.
    fn drawing(&mut self, consumed: usize) -> Result<(), Fault> {
        let want = if self.stream.band_rows == 0 {
            Position::Frame
        } else {
            Position::Band
        };
        if self.at != want {
            return Err(Fault::OutOfPosition);
        }
        self.count(consumed)
    }

    /// Count a frame record against what the consumer retains.
    fn count(&mut self, consumed: usize) -> Result<(), Fault> {
        let used = u64::from(self.frame_used) + consumed as u64;
        if self.limits.frame_bytes != 0 && used > u64::from(self.limits.frame_bytes) {
            return Err(Fault::FrameTooLarge);
        }
        self.frame_used = used.min(u64::from(u32::MAX)) as u32;
        Ok(())
    }

    /// Whether the state's matrix has a non-identity linear part.
    fn under_matrix(&self) -> bool {
        !self.matrix.is_translation()
    }

    /// `rect`, translated, stays inside i32 at both corners; under a
    /// non-translation matrix its corners go through M as path points, so
    /// they lie within `PATH_COORD_MAX`.
    fn placed(&self, r: &Rect) -> Result<(), Fault> {
        if self.under_matrix() {
            let x1 = i64::from(r.x) + i64::from(r.w);
            let y1 = i64::from(r.y) + i64::from(r.h);
            let within = |v: i64| v.unsigned_abs() <= PATH_COORD_MAX as u64;
            if !within(i64::from(r.x)) || !within(i64::from(r.y)) || !within(x1) || !within(y1) {
                return Err(Fault::FxOverflow);
            }
            return Ok(());
        }
        let x = fx_sum(i64::from(r.x), i64::from(self.matrix.tx))?;
        let y = fx_sum(i64::from(r.y), i64::from(self.matrix.ty))?;
        fx_sum(i64::from(x), i64::from(r.w))?;
        fx_sum(i64::from(y), i64::from(r.h))?;
        Ok(())
    }

    /// An operation that draws under a non-translation matrix needs
    /// `transform`.
    fn transformed(&self) -> Result<(), Fault> {
        if self.under_matrix() {
            self.op(OP_TRANSFORM)?;
        }
        Ok(())
    }

    /// An axis-aligned operation: a fault under a non-translation matrix.
    fn axis_aligned(&self) -> Result<(), Fault> {
        if self.under_matrix() {
            return Err(Fault::UnderTransform);
        }
        Ok(())
    }

    /// The consumer draws paths: fills, strokes or both.
    fn op_path(&self) -> Result<(), Fault> {
        if self.limits.ops & (OP_FILL_PATH | OP_STROKE_PATH) == 0 {
            return Err(Fault::NotAdmitted);
        }
        Ok(())
    }

    /// The colour a record paints with is admitted: the current colour
    /// under `current`; under `paint`, a paint in the state whose chain
    /// `M · record · P` composes within the bounds.
    fn source(&self, current: bool, paint: bool, record: &Transform) -> Result<(), Fault> {
        if current {
            self.op(OP_CURRENT_COLOR)?;
        }
        if paint {
            let Some(p) = self.paint else {
                return Err(Fault::NoPaint);
            };
            let chain = compose(&self.matrix, record)?;
            self.placement(&compose(&chain, &p.transform)?)?;
        }
        Ok(())
    }

    /// `t` composed onto the state's matrix, its translation within
    /// `PLACE_MAX`: the effective transform of a record.
    fn placement(&self, t: &Transform) -> Result<Transform, Fault> {
        let m = compose(&self.matrix, t)?;
        let within = |v: i32| v.unsigned_abs() <= PLACE_MAX as u32;
        if !within(m.tx) || !within(m.ty) {
            return Err(Fault::FxOverflow);
        }
        Ok(m)
    }

    /// A path placed by `t` composed onto the state's matrix, within
    /// `PLACE_MAX`, naming a usable path.
    fn path(&mut self, path: u16, t: &Transform) -> Result<(), Fault> {
        self.placement(t)?;
        let r = self.named(path)?;
        if r.kind != RES_PATH && r.kind != RES_PATH_PACK {
            return Err(Fault::ResourceUnusable);
        }
        Ok(())
    }

    /// One more clip path: a slot within `clip_paths`.
    fn clip_path_slot(&mut self) -> Result<(), Fault> {
        if self.clip_paths >= self.limits.clip_paths {
            return Err(Fault::ClipPathOverflow);
        }
        self.clip_paths += 1;
        Ok(())
    }

    /// A drawn pack's live state meets the facts: its groups inside the
    /// open ones within `layer_depth`, its clips (and `extra`, the `dst`
    /// clip of a PICTURE under a matrix) beside the live clip paths within
    /// `clip_paths`.
    fn pack_fits(&self, r: &Resource, extra: u8) -> Result<(), Fault> {
        if u32::from(self.groups) + u32::from(r.depth) > u32::from(self.limits.layer_depth) {
            return Err(Fault::LayerDepth);
        }
        if u32::from(self.clip_paths) + u32::from(r.clips) + u32::from(extra)
            > u32::from(self.limits.clip_paths)
        {
            return Err(Fault::ClipPathOverflow);
        }
        Ok(())
    }

    /// Live, usable resource `id`, marked as named by the frame.
    fn named(&mut self, id: u16) -> Result<Resource, Fault> {
        match self.resources.get_mut(id as usize) {
            Some(r) if r.state == ResourceState::Usable => {
                r.named = true;
                Ok(*r)
            }
            _ => Err(Fault::ResourceUnusable),
        }
    }

    /// A free slot for a definition or reference of `id`.
    fn free_slot(&mut self, id: u16) -> Result<&mut Resource, Fault> {
        if id >= self.stream.max_resources {
            return Err(Fault::ResourceLimit);
        }
        match self.resources.get_mut(id as usize) {
            Some(r) if r.state == ResourceState::Free => Ok(r),
            _ => Err(Fault::ResourceLimit),
        }
    }

    /// Push the whole state as `level`.
    fn push(&mut self, level: Level) -> Result<(), Fault> {
        if self.depth >= usize::from(self.stream.max_depth) {
            return Err(Fault::StackOverflow);
        }
        self.stack[self.depth] = Saved {
            matrix: self.matrix,
            rounded_clips: self.rounded_clips,
            clip_paths: self.clip_paths,
            alpha: self.alpha,
            palette: self.palette,
            paint: self.paint,
            level,
        };
        self.depth += 1;
        Ok(())
    }

    /// Pop the whole state.
    fn pop(&mut self) {
        self.depth -= 1;
        let s = self.stack[self.depth];
        self.matrix = s.matrix;
        self.rounded_clips = s.rounded_clips;
        self.clip_paths = s.clip_paths;
        self.alpha = s.alpha;
        self.palette = s.palette;
        self.paint = s.paint;
    }

    fn check(&mut self, record: &Record<'_>, consumed: usize) -> Result<Admitted, Fault> {
        if let Record::Stream(s) = record {
            let l = &self.limits;
            let unbanded_ok = l.frame_bytes != 0;
            let banded_ok = l.frame_bytes != 0 || s.band_rows <= l.band_rows;
            if s.width > l.max_width
                || s.height > l.max_height
                || s.max_depth > l.max_depth
                || s.max_resources > l.max_resources
                || s.resource_bytes > l.resource_bytes
                || s.band_rows == 0 && !unbanded_ok
                || s.band_rows != 0 && !banded_ok
            {
                return Err(Fault::StreamLimit);
            }
            self.resources.fill(Resource::FREE);
            self.live_bytes = 0;
            self.stream = *s;
            self.last_revision = None;
            self.reset_state();
            self.at = Position::Open;
            return Ok(Admitted::Stream);
        }
        if self.at == Position::Closed {
            return Err(Fault::OutOfPosition);
        }
        // A mask group's LAYER_END is followed by the LAYER_BEGIN of the
        // group it masks, and by nothing else.
        if self.mask_pending
            && !matches!(
                record,
                Record::LayerBegin {
                    kind: LAYER_GROUP,
                    ..
                }
            )
        {
            return Err(Fault::MaskUnused);
        }
        // A FILTER is followed by the LAYER_BEGIN of its filter group.
        let filter_group = matches!(
            record,
            Record::LayerBegin {
                kind: LAYER_FILTER,
                ..
            }
        );
        if self.filter_pending != filter_group {
            return Err(Fault::FilterUnpaired);
        }
        match record {
            Record::Stream(_) => {}
            Record::End => {
                if self.at != Position::Open {
                    return Err(Fault::OutOfPosition);
                }
                self.at = Position::Closed;
                return Ok(Admitted::End);
            }
            Record::ResDef(d) => {
                if d.kind == RES_PATH {
                    self.op_path()?;
                } else {
                    let formats = if d.kind == RES_PIXMAP {
                        self.limits.pixmap_formats
                    } else {
                        self.limits.glyph_formats
                    };
                    if d.format >= 8 || formats & (1 << d.format) == 0 {
                        return Err(Fault::NotAdmitted);
                    }
                }
                let live = u64::from(self.live_bytes) + u64::from(d.total_len);
                if live > u64::from(self.stream.resource_bytes) {
                    return Err(Fault::ResourceLimit);
                }
                let slot = self.free_slot(d.id)?;
                *slot = Resource {
                    state: ResourceState::Filling,
                    kind: d.kind,
                    format: d.format,
                    width: d.width,
                    height: d.height,
                    total_len: d.total_len,
                    ..Resource::FREE
                };
                self.live_bytes = live as u32;
            }
            Record::ResData { id, offset, bytes } => {
                let Some(r) = self
                    .resources
                    .get_mut(*id as usize)
                    .filter(|r| r.state == ResourceState::Filling)
                else {
                    return Err(Fault::ResourceData);
                };
                let len = bytes.len() as u64;
                if u64::from(*offset) + len > u64::from(r.total_len)
                    || u64::from(r.received) + len > u64::from(r.total_len)
                {
                    return Err(Fault::ResourceData);
                }
                r.received += len as u32;
                if r.received == r.total_len {
                    r.state = ResourceState::Unresolved;
                    return Ok(Admitted::ResourceComplete { id: *id });
                }
            }
            Record::ResDrop { id } => match self.resources.get_mut(*id as usize) {
                Some(r) if r.state != ResourceState::Free && !r.dropped => r.dropped = true,
                _ => return Err(Fault::ResourceUnusable),
            },
            Record::ResRef(r) => {
                self.op(OP_RES_REF)?;
                if r.kind == RES_PATH || r.kind == RES_PATH_PACK {
                    self.op_path()?;
                } else if r.kind == RES_PICTURE_PACK {
                    self.op(OP_PICTURE)?;
                    self.op(OP_FILL_PATH)?;
                } else if self.limits.glyph_formats & (1 << r.format) == 0 {
                    return Err(Fault::NotAdmitted);
                } else if r.format == GLYPH_PICTURE {
                    self.op(OP_PICTURE)?;
                    self.op(OP_FILL_PATH)?;
                }
                let slot = self.free_slot(r.id)?;
                *slot = Resource {
                    state: ResourceState::Unresolved,
                    kind: r.kind,
                    format: r.format,
                    referenced: true,
                    selector: r.selector,
                    ..Resource::FREE
                };
                return Ok(Admitted::ResourceReferenced { id: r.id });
            }
            Record::Frame {
                generation,
                revision,
                damage,
            } => {
                if self.at != Position::Open {
                    return Err(Fault::OutOfPosition);
                }
                if *generation != self.stream.generation {
                    return Err(Fault::Generation);
                }
                if self.last_revision.is_some_and(|last| *revision <= last) {
                    return Err(Fault::Revision);
                }
                let s = &self.stream;
                if damage.w == 0
                    || damage.h == 0
                    || u32::from(damage.x) + u32::from(damage.w) > u32::from(s.width)
                    || u32::from(damage.y) + u32::from(damage.h) > u32::from(s.height)
                {
                    return Err(Fault::BadDamage);
                }
                if self.limits.damage_full && (damage.w != s.width || damage.h != s.height) {
                    return Err(Fault::PartialDamage);
                }
                for r in self.resources.iter_mut() {
                    r.named = false;
                }
                self.frame_revision = *revision;
                self.damage = *damage;
                self.band_floor = u32::from(damage.y);
                self.frame_used = 0;
                self.reset_state();
                self.at = Position::Frame;
                self.count(consumed)?;
            }
            Record::Band { y, rows } => {
                if self.stream.band_rows == 0 || !self.in_frame() {
                    return Err(Fault::OutOfPosition);
                }
                if self.groups > 0 {
                    return Err(Fault::LayerOpen);
                }
                let end = u32::from(*y) + u32::from(*rows);
                if *rows == 0
                    || *rows > self.stream.band_rows
                    || u32::from(*y) < self.band_floor
                    || end > u32::from(self.damage.y) + u32::from(self.damage.h)
                {
                    return Err(Fault::BadBand);
                }
                self.band_floor = end;
                self.reset_state();
                self.at = Position::Band;
                self.count(consumed)?;
            }
            Record::Commit { revision } => {
                if !self.in_frame() {
                    return Err(Fault::OutOfPosition);
                }
                if self.groups > 0 {
                    return Err(Fault::LayerOpen);
                }
                if *revision != self.frame_revision {
                    return Err(Fault::Revision);
                }
                self.count(consumed)?;
                for r in self.resources.iter_mut() {
                    if r.state != ResourceState::Free && r.dropped && !r.named {
                        if !r.referenced {
                            self.live_bytes -= r.total_len;
                        }
                        *r = Resource::FREE;
                    }
                }
                self.last_revision = Some(*revision);
                self.reset_state();
                self.at = Position::Open;
                return Ok(Admitted::Commit);
            }
            Record::Save => {
                self.drawing(consumed)?;
                self.push(Level::Save)?;
            }
            Record::Restore => {
                self.drawing(consumed)?;
                if self.depth == 0 {
                    return Err(Fault::StackUnderflow);
                }
                if self.stack[self.depth - 1].level != Level::Save {
                    return Err(Fault::LayerUnbalanced);
                }
                self.pop();
            }
            Record::ClipRect(rect) => {
                self.drawing(consumed)?;
                self.op(OP_CLIP_RECT)?;
                self.placed(rect)?;
                if self.under_matrix() {
                    self.op(OP_CLIP_PATH)?;
                    self.clip_path_slot()?;
                }
            }
            Record::ClipRRect { rect, .. } => {
                self.drawing(consumed)?;
                self.op(OP_CLIP_RRECT)?;
                self.axis_aligned()?;
                self.placed(rect)?;
                if self.rounded_clips >= self.stream.max_depth {
                    return Err(Fault::ClipOverflow);
                }
                self.rounded_clips += 1;
            }
            Record::Translate { dx, dy } => {
                self.drawing(consumed)?;
                self.op(OP_TRANSLATE)?;
                self.matrix = compose(&self.matrix, &Transform::at(*dx, *dy))?;
            }
            Record::CurrentColor(_) => {
                self.drawing(consumed)?;
                self.op(OP_CURRENT_COLOR)?;
            }
            Record::Transform(t) => {
                self.drawing(consumed)?;
                self.op(OP_TRANSFORM)?;
                self.matrix = compose(&self.matrix, t)?;
            }
            Record::Alpha(alpha) => {
                self.drawing(consumed)?;
                self.op(OP_ALPHA)?;
                self.alpha = *alpha;
            }
            Record::Palette(index) => {
                self.drawing(consumed)?;
                self.op(OP_PALETTE)?;
                self.palette = *index;
            }
            Record::Paint(paint) => {
                self.drawing(consumed)?;
                let kind = paint.kind();
                self.op(paint_op(kind).ok_or(Fault::BadValue)?)?;
                let stops = paint.count();
                if stops > usize::from(self.limits.gradient_stops) {
                    return Err(Fault::BadStops);
                }
                if let Geometry::Pattern { res, tile, .. } = paint.geometry {
                    let r = self.named(res)?;
                    if r.kind != RES_PIXMAP {
                        return Err(Fault::ResourceUnusable);
                    }
                    if u32::from(tile.x) + u32::from(tile.w) > u32::from(r.width)
                        || u32::from(tile.y) + u32::from(tile.h) > u32::from(r.height)
                    {
                        return Err(Fault::PixmapSource);
                    }
                }
                self.paint = Some(PaintState {
                    kind,
                    stops: stops as u8,
                    transform: paint.transform,
                });
            }
            Record::ClipPath {
                path, transform, ..
            } => {
                self.drawing(consumed)?;
                self.op(OP_CLIP_PATH)?;
                self.path(*path, transform)?;
                self.clip_path_slot()?;
            }
            Record::Filter(program) => {
                self.drawing(consumed)?;
                self.op(OP_FILTER)?;
                if self.filtering {
                    return Err(Fault::FilterNested);
                }
                if program.reach() > u32::from(self.limits.filter_reach)
                    || program.results() > self.limits.filter_results
                {
                    return Err(Fault::FilterLimit);
                }
                self.filter_pending = true;
            }
            Record::LayerBegin { bounds, kind, .. } => {
                self.drawing(consumed)?;
                let level = match *kind {
                    LAYER_GROUP => {
                        self.op(OP_LAYER)?;
                        Level::Group {
                            masked: self.mask_pending,
                        }
                    }
                    LAYER_FILTER => {
                        self.op(OP_FILTER)?;
                        Level::Filter
                    }
                    _ => {
                        self.op(OP_MASK)?;
                        Level::Mask
                    }
                };
                self.placed(bounds)?;
                if self.groups >= self.limits.layer_depth {
                    return Err(Fault::LayerDepth);
                }
                if level == Level::Mask && self.masks >= self.limits.mask_depth {
                    return Err(Fault::MaskDepth);
                }
                self.push(level)?;
                if level == Level::Mask {
                    self.masks += 1;
                }
                self.mask_pending = false;
                self.filter_pending = false;
                self.filtering |= level == Level::Filter;
                self.groups += 1;
                self.alpha = 255;
            }
            Record::LayerEnd => {
                self.drawing(consumed)?;
                self.op(OP_LAYER)?;
                if self.depth == 0 {
                    return Err(Fault::LayerUnbalanced);
                }
                match self.stack[self.depth - 1].level {
                    Level::Save => return Err(Fault::LayerUnbalanced),
                    Level::Group { masked } => {
                        if masked {
                            self.masks -= 1;
                        }
                    }
                    Level::Mask => self.mask_pending = true,
                    Level::Filter => self.filtering = false,
                }
                self.pop();
                self.groups -= 1;
            }
            Record::FillRect {
                rect,
                current,
                paint,
                ..
            } => {
                self.drawing(consumed)?;
                self.op(OP_FILL_RECT)?;
                self.transformed()?;
                self.source(*current, *paint, &Transform::IDENTITY)?;
                self.placed(rect)?;
            }
            Record::FillRRect {
                rect,
                current,
                paint,
                ..
            } => {
                self.drawing(consumed)?;
                self.op(OP_FILL_RRECT)?;
                self.axis_aligned()?;
                self.source(*current, *paint, &Transform::IDENTITY)?;
                self.placed(rect)?;
            }
            Record::FillArcBand(b) => {
                self.drawing(consumed)?;
                self.op(OP_ARC_BAND)?;
                self.axis_aligned()?;
                self.source(b.current, b.paint, &Transform::IDENTITY)?;
                // The outer ellipse's box: every pixel the band reaches.
                let (rx, ry) = (i64::from(b.outer[0]), i64::from(b.outer[1]));
                let wide = |v: i64| i32::try_from(v).map_err(|_| Fault::FxOverflow);
                self.placed(&Rect {
                    x: wide(i64::from(b.centre[0]) - rx)?,
                    y: wide(i64::from(b.centre[1]) - ry)?,
                    w: wide(2 * rx)?,
                    h: wide(2 * ry)?,
                })?;
            }
            Record::Border {
                rect,
                current,
                paint,
                ..
            } => {
                self.drawing(consumed)?;
                self.op(OP_BORDER)?;
                self.axis_aligned()?;
                self.source(*current, *paint, &Transform::IDENTITY)?;
                self.placed(rect)?;
            }
            Record::BorderSides(b) => {
                self.drawing(consumed)?;
                self.op(OP_BORDER_SIDES)?;
                self.axis_aligned()?;
                self.source(b.current, b.paint, &Transform::IDENTITY)?;
                self.placed(&b.rect)?;
            }
            Record::Pixmap {
                id,
                src,
                dst,
                filter,
            } => {
                self.drawing(consumed)?;
                self.op(OP_PIXMAP)?;
                if *filter == FILTER_AREA {
                    self.op(OP_FILTER_AREA)?;
                }
                self.transformed()?;
                self.placed(dst)?;
                let r = self.named(*id)?;
                if r.kind != RES_PIXMAP {
                    return Err(Fault::ResourceUnusable);
                }
                if u32::from(src.x) + u32::from(src.w) > u32::from(r.width)
                    || u32::from(src.y) + u32::from(src.h) > u32::from(r.height)
                {
                    return Err(Fault::PixmapSource);
                }
            }
            Record::Glyphs(g) => {
                self.drawing(consumed)?;
                self.op(OP_GLYPHS)?;
                self.source(g.current, g.paint, &Transform::IDENTITY)?;
                let r = self.named(g.res)?;
                if r.kind != RES_GLYPH_STRIKE && r.kind != RES_GLYPH_PACK {
                    return Err(Fault::ResourceUnusable);
                }
                let pictures = r.is_pictures();
                if pictures {
                    self.pack_fits(&r, 0)?;
                } else {
                    self.axis_aligned()?;
                }
                let within = |v: i64| v.unsigned_abs() <= PLACE_MAX as u64;
                let (tx, ty) = self.translation();
                let mut x = i64::from(fx_sum(i64::from(g.x), i64::from(tx))?);
                let y = i64::from(fx_sum(i64::from(g.y), i64::from(ty))?);
                for (glyph, dx, dy) in g.iter() {
                    if u32::from(glyph) >= r.glyphs {
                        return Err(Fault::GlyphIndex);
                    }
                    x = i64::from(fx_sum(x, i64::from(dx))?);
                    let gy = i64::from(fx_sum(y, i64::from(dy))?);
                    if pictures && (!within(x) || !within(gy)) {
                        return Err(Fault::FxOverflow);
                    }
                }
            }
            Record::Surface {
                input, dst, filter, ..
            } => {
                self.drawing(consumed)?;
                self.op(OP_SURFACE)?;
                if *filter == FILTER_AREA {
                    self.op(OP_FILTER_AREA)?;
                }
                self.transformed()?;
                self.placed(dst)?;
                if *input >= self.limits.surfaces {
                    return Err(Fault::SurfaceInput);
                }
            }
            Record::FillPath {
                path,
                current,
                paint,
                transform,
                ..
            } => {
                self.drawing(consumed)?;
                self.op(OP_FILL_PATH)?;
                self.source(*current, *paint, transform)?;
                self.path(*path, transform)?;
            }
            Record::StrokePath {
                path,
                current,
                paint,
                transform,
                ..
            } => {
                self.drawing(consumed)?;
                self.op(OP_STROKE_PATH)?;
                self.source(*current, *paint, transform)?;
                self.path(*path, transform)?;
            }
            Record::StrokePathDashed(d) => {
                self.drawing(consumed)?;
                self.op(OP_DASH)?;
                self.op(OP_STROKE_PATH)?;
                self.source(d.current, d.paint, &d.transform)?;
                self.path(d.path, &d.transform)?;
                return Ok(Admitted::Dashed { id: d.path });
            }
            Record::Picture {
                res,
                entry,
                dst,
                current,
                ..
            } => {
                self.drawing(consumed)?;
                self.op(OP_PICTURE)?;
                self.source(*current, false, &Transform::IDENTITY)?;
                self.placed(dst)?;
                let r = self.named(*res)?;
                if r.kind != RES_PICTURE_PACK {
                    return Err(Fault::ResourceUnusable);
                }
                if *entry >= r.glyphs {
                    return Err(Fault::PictureEntry);
                }
                let dst_clip = if self.under_matrix() {
                    self.op(OP_CLIP_PATH)?;
                    1
                } else {
                    0
                };
                self.pack_fits(&r, dst_clip)?;
                return Ok(Admitted::Picture {
                    id: *res,
                    entry: *entry,
                });
            }
            Record::ShadowRRect {
                rect,
                sigma,
                spread,
                ..
            } => {
                self.drawing(consumed)?;
                self.op(OP_SHADOW)?;
                self.transformed()?;
                self.placed(rect)?;
                if self.under_matrix() {
                    // Everything the shadow can reach, in current
                    // coordinates, is a place the matrix maps.
                    let reach = i64::from(spread.unsigned_abs()) + 4 * i64::from(*sigma);
                    let wide = |v: i64| i32::try_from(v).map_err(|_| Fault::FxOverflow);
                    self.placed(&Rect {
                        x: wide(i64::from(rect.x) - reach)?,
                        y: wide(i64::from(rect.y) - reach)?,
                        w: wide(i64::from(rect.w.max(0)) + 2 * reach)?,
                        h: wide(i64::from(rect.h.max(0)) + 2 * reach)?,
                    })?;
                }
            }
        }
        Ok(Admitted::Record)
    }
}

/// Whether a consumer with `limits` draws a picture pack of `summary`:
/// each flag's op (`NotAdmitted`) and each count's fact
/// (`ResourceLimit`). What `Sequence::resolve_picture` judges, for a
/// caller that wants the verdict before it references the pack.
pub fn pack_admission(limits: &Limits, s: &picture_pack::Summary) -> Result<(), Fault> {
    use picture_pack::{
        FLAG_CLIPS, FLAG_DASHES, FLAG_GRADIENTS, FLAG_GROUPS, FLAG_PALETTES, FLAG_STROKES,
        FLAG_SWEEPS,
    };
    const KNOWN: u8 = FLAG_STROKES
        | FLAG_GRADIENTS
        | FLAG_SWEEPS
        | FLAG_GROUPS
        | FLAG_CLIPS
        | FLAG_DASHES
        | FLAG_PALETTES;
    let needs = |flag: u8, ops: u64| s.flags & flag != 0 && limits.ops & ops != ops;
    if s.flags & !KNOWN != 0
        || needs(FLAG_STROKES, OP_STROKE_PATH)
        || (s.flags & FLAG_GRADIENTS != 0
            && limits.ops & (OP_GRADIENT_LINEAR | OP_GRADIENT_RADIAL) == 0)
        || needs(FLAG_SWEEPS, OP_GRADIENT_SWEEP)
        || needs(FLAG_GROUPS, OP_LAYER)
        || needs(FLAG_CLIPS, OP_CLIP_PATH)
        || needs(FLAG_DASHES, OP_DASH | OP_STROKE_PATH)
        || needs(FLAG_PALETTES, OP_PALETTE)
    {
        return Err(Fault::NotAdmitted);
    }
    for kind in [PAINT_LINEAR, PAINT_RADIAL, PAINT_SWEEP] {
        if s.gradients & (1 << kind) != 0 {
            let op = paint_op(kind).unwrap_or(0);
            if limits.ops & op != op {
                return Err(Fault::NotAdmitted);
            }
        }
    }
    if s.commands > limits.path_commands
        || s.edges > limits.path_edges
        || s.depth > limits.layer_depth
        || s.clips > limits.clip_paths
        || s.stops > limits.gradient_stops
    {
        return Err(Fault::ResourceLimit);
    }
    Ok(())
}

/// A path resource's data (`RES_PATH`, format `PATH_FX`) and a path pack
/// (`RES_PATH_PACK`): see PATHS in the contract's header.
pub mod path {
    use super::{Fault, CURVE_SEGMENTS_MAX, PATH_COMMANDS_MAX, PATH_COORD_MAX, PATH_EDGES_MAX};
    use crate::wire::le;

    /// Bytes of a path's header.
    pub const HEADER: usize = 24;
    pub const OFF_X0: usize = 0;
    pub const OFF_Y0: usize = 4;
    pub const OFF_X1: usize = 8;
    pub const OFF_Y1: usize = 12;
    pub const OFF_COMMANDS: usize = 16;
    pub const OFF_EDGES: usize = 20;

    /// Command verbs.
    pub const MOVE: u8 = 0;
    pub const LINE: u8 = 1;
    pub const QUAD: u8 = 2;
    pub const CUBIC: u8 = 3;
    pub const CLOSE: u8 = 4;

    /// Bytes of one point.
    pub const POINT: usize = 8;

    /// A path's header: its box, inclusive, and its counts.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Header {
        pub x0: i32,
        pub y0: i32,
        pub x1: i32,
        pub y1: i32,
        pub commands: u32,
        pub edges: u32,
    }

    /// One command, its points in the path's coordinates (fx).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Command {
        Move([i32; 2]),
        Line([i32; 2]),
        Quad([i32; 2], [i32; 2]),
        Cubic([i32; 2], [i32; 2], [i32; 2]),
        Close,
    }

    impl Command {
        fn verb(&self) -> u8 {
            match self {
                Command::Move(_) => MOVE,
                Command::Line(_) => LINE,
                Command::Quad(..) => QUAD,
                Command::Cubic(..) => CUBIC,
                Command::Close => CLOSE,
            }
        }

        /// The command's points, and how many there are.
        pub fn points(&self) -> ([[i32; 2]; 3], usize) {
            match *self {
                Command::Move(p) | Command::Line(p) => ([p, [0; 2], [0; 2]], 1),
                Command::Quad(c, p) => ([c, p, [0; 2]], 2),
                Command::Cubic(c1, c2, p) => ([c1, c2, p], 3),
                Command::Close => ([[0; 2]; 3], 0),
            }
        }
    }

    /// Points a verb carries; `None` for a byte that is no verb.
    pub const fn points_of(verb: u8) -> Option<usize> {
        match verb {
            MOVE | LINE => Some(1),
            QUAD => Some(2),
            CUBIC => Some(3),
            CLOSE => Some(0),
            _ => None,
        }
    }

    /// The flattened segments a verb can take whatever the transform.
    pub const fn edges_of(verb: u8) -> u32 {
        match verb {
            MOVE | LINE => 1,
            QUAD | CUBIC => CURVE_SEGMENTS_MAX,
            _ => 0,
        }
    }

    /// A path read in place.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Path<'a> {
        pub header: Header,
        commands: &'a [u8],
    }

    impl<'a> Path<'a> {
        /// The header and the command bytes, unchecked: for drawing a path
        /// `check` has passed. `None` when the bytes are shorter than a
        /// header.
        pub fn read(bytes: &'a [u8]) -> Option<Path<'a>> {
            if bytes.len() < HEADER {
                return None;
            }
            Some(Path {
                header: Header {
                    x0: le::read_i32(bytes, OFF_X0),
                    y0: le::read_i32(bytes, OFF_Y0),
                    x1: le::read_i32(bytes, OFF_X1),
                    y1: le::read_i32(bytes, OFF_Y1),
                    commands: le::read_u32(bytes, OFF_COMMANDS),
                    edges: le::read_u32(bytes, OFF_EDGES),
                },
                commands: &bytes[HEADER..],
            })
        }

        /// The path the bytes are, every rule of the contract checked: the
        /// box, each point inside it, every subpath opened by MOVE, the
        /// counts and that the commands fill the bytes exactly. A broken
        /// rule is `ResourceUnusable`.
        pub fn check(bytes: &'a [u8]) -> Result<Path<'a>, Fault> {
            const BAD: Fault = Fault::ResourceUnusable;
            let path = Path::read(bytes).ok_or(BAD)?;
            let h = path.header;
            let within = |v: i32| v.unsigned_abs() <= PATH_COORD_MAX as u32;
            if h.x0 > h.x1 || h.y0 > h.y1 || ![h.x0, h.y0, h.x1, h.y1].into_iter().all(within) {
                return Err(BAD);
            }
            if h.commands > PATH_COMMANDS_MAX || h.edges > PATH_EDGES_MAX {
                return Err(BAD);
            }
            let (mut count, mut edges) = (0u32, 0u32);
            let mut open = false;
            let mut at = 0usize;
            let b = path.commands;
            while at < b.len() {
                let verb = b[at];
                let points = points_of(verb).ok_or(BAD)?;
                let end = at + 1 + points * POINT;
                if end > b.len() {
                    return Err(BAD);
                }
                match verb {
                    MOVE => open = true,
                    CLOSE if open => open = false,
                    _ if open => {}
                    _ => return Err(BAD),
                }
                for i in 0..points {
                    let x = le::read_i32(b, at + 1 + i * POINT);
                    let y = le::read_i32(b, at + 5 + i * POINT);
                    if x < h.x0 || x > h.x1 || y < h.y0 || y > h.y1 {
                        return Err(BAD);
                    }
                }
                count = count.checked_add(1).ok_or(BAD)?;
                edges = edges.saturating_add(edges_of(verb));
                at = end;
            }
            if count != h.commands || edges != h.edges {
                return Err(BAD);
            }
            Ok(path)
        }

        /// The commands, in order. On bytes `check` refuses they stop at
        /// the first that does not fit.
        pub fn commands(&self) -> Commands<'a> {
            Commands {
                bytes: self.commands,
                at: 0,
            }
        }
    }

    /// The commands of a path.
    #[derive(Clone)]
    pub struct Commands<'a> {
        bytes: &'a [u8],
        at: usize,
    }

    impl Iterator for Commands<'_> {
        type Item = Command;

        fn next(&mut self) -> Option<Command> {
            let b = self.bytes;
            let verb = *b.get(self.at)?;
            let points = points_of(verb)?;
            let end = self.at + 1 + points * POINT;
            if end > b.len() {
                self.at = b.len();
                return None;
            }
            let p = |i: usize| {
                let at = self.at + 1 + i * POINT;
                [le::read_i32(b, at), le::read_i32(b, at + 4)]
            };
            let command = match verb {
                MOVE => Command::Move(p(0)),
                LINE => Command::Line(p(0)),
                QUAD => Command::Quad(p(0), p(1)),
                CUBIC => Command::Cubic(p(0), p(1), p(2)),
                _ => Command::Close,
            };
            self.at = end;
            Some(command)
        }
    }

    /// Bytes `commands` encode to, header included.
    pub fn encoded_len(commands: &[Command]) -> usize {
        HEADER
            + commands
                .iter()
                .map(|c| 1 + c.points().1 * POINT)
                .sum::<usize>()
    }

    /// Write a path of `commands` into the front of `out`, its box the
    /// tightest around its points (zero for a path without any), its
    /// counts computed. `None` when `out` is too small or the result is a
    /// path `Path::check` refuses.
    pub fn encode(commands: &[Command], out: &mut [u8]) -> Option<usize> {
        let (mut x0, mut y0, mut x1, mut y1) = (i32::MAX, i32::MAX, i32::MIN, i32::MIN);
        for c in commands {
            let (pts, n) = c.points();
            for p in &pts[..n] {
                x0 = x0.min(p[0]);
                y0 = y0.min(p[1]);
                x1 = x1.max(p[0]);
                y1 = y1.max(p[1]);
            }
        }
        if x0 > x1 {
            (x0, y0, x1, y1) = (0, 0, 0, 0);
        }
        let header = Header {
            x0,
            y0,
            x1,
            y1,
            commands: u32::try_from(commands.len()).ok()?,
            edges: commands
                .iter()
                .fold(0u32, |e, c| e.saturating_add(edges_of(c.verb()))),
        };
        encode_with(&header, commands, out)
    }

    /// Write a path with the stated `header` (its box and counts as given)
    /// into the front of `out`. `None` when `out` is too small or the
    /// result is a path `Path::check` refuses.
    pub fn encode_with(header: &Header, commands: &[Command], out: &mut [u8]) -> Option<usize> {
        let total = encoded_len(commands);
        let out = out.get_mut(..total)?;
        let h = header;
        for (i, v) in [h.x0, h.y0, h.x1, h.y1].into_iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
        }
        out[OFF_COMMANDS..OFF_COMMANDS + 4].copy_from_slice(&h.commands.to_le_bytes());
        out[OFF_EDGES..OFF_EDGES + 4].copy_from_slice(&h.edges.to_le_bytes());
        let mut at = HEADER;
        for c in commands {
            out[at] = c.verb();
            at += 1;
            let (pts, n) = c.points();
            for p in &pts[..n] {
                out[at..at + 4].copy_from_slice(&p[0].to_le_bytes());
                out[at + 4..at + 8].copy_from_slice(&p[1].to_le_bytes());
                at += POINT;
            }
        }
        Path::check(out).ok()?;
        Some(total)
    }

    /// Path `selector` (from 1) of a path pack: its bytes, unchecked as a
    /// path. `None` when the pack's table does not hold it.
    pub fn pack_entry(pack: &[u8], selector: u32) -> Option<&[u8]> {
        if pack.len() < 4 {
            return None;
        }
        let count = le::read_u32(pack, 0) as usize;
        let index = (selector as usize).checked_sub(1)?;
        if index >= count {
            return None;
        }
        let table = count.checked_mul(4)?.checked_add(4)?;
        if table > pack.len() {
            return None;
        }
        let offset = |i: usize| le::read_u32(pack, 4 + 4 * i) as usize;
        let start = offset(index);
        let end = if index + 1 < count {
            offset(index + 1)
        } else {
            pack.len()
        };
        let floor = if index == 0 { table } else { offset(index - 1) };
        if (index == 0 && start != table) || start < floor || start > end || end > pack.len() {
            return None;
        }
        pack.get(start..end)
    }
}

/// Filter programs (Amendment D): the FILTER record's payload, its checks
/// and its reach. The pixels are `fluxor_sdk::video::raster::filter`'s.
pub mod filter {
    use super::{Fault, Rect, PATH_COORD_MAX};
    use crate::wire::le;

    /// Primitive ops.
    pub const BLUR: u8 = 0;
    pub const OFFSET: u8 = 1;
    pub const FLOOD: u8 = 2;
    pub const COLOR_MATRIX: u8 = 3;
    pub const COMPOSITE: u8 = 4;
    pub const MERGE: u8 = 5;
    pub const COMPONENT_TRANSFER: u8 = 6;
    pub const MORPHOLOGY: u8 = 7;
    pub const BLEND: u8 = 8;
    pub const TILE: u8 = 9;
    pub const OP_COUNT: u8 = 10;

    /// Inputs besides a result slot: the group's content, and its alpha
    /// alone.
    pub const SOURCE_GRAPHIC: u8 = 0xFE;
    pub const SOURCE_ALPHA: u8 = 0xFF;

    /// A primitive's colour space.
    pub const SPACE_SRGB: u8 = 0;
    pub const SPACE_LINEAR: u8 = 1;

    /// COMPOSITE operators.
    pub const OVER: u8 = 0;
    pub const IN: u8 = 1;
    pub const OUT: u8 = 2;
    pub const ATOP: u8 = 3;
    pub const XOR: u8 = 4;
    pub const ARITHMETIC: u8 = 5;

    /// MORPHOLOGY operators.
    pub const ERODE: u8 = 0;
    pub const DILATE: u8 = 1;

    /// BLEND modes, the W3C compositing order.
    pub const BLEND_NORMAL: u8 = 0;
    pub const BLEND_MULTIPLY: u8 = 1;
    pub const BLEND_SCREEN: u8 = 2;
    pub const BLEND_OVERLAY: u8 = 3;
    pub const BLEND_DARKEN: u8 = 4;
    pub const BLEND_LIGHTEN: u8 = 5;
    pub const BLEND_COLOR_DODGE: u8 = 6;
    pub const BLEND_COLOR_BURN: u8 = 7;
    pub const BLEND_HARD_LIGHT: u8 = 8;
    pub const BLEND_SOFT_LIGHT: u8 = 9;
    pub const BLEND_DIFFERENCE: u8 = 10;
    pub const BLEND_EXCLUSION: u8 = 11;
    pub const BLEND_HUE: u8 = 12;
    pub const BLEND_SATURATION: u8 = 13;
    pub const BLEND_COLOR: u8 = 14;
    pub const BLEND_LUMINOSITY: u8 = 15;
    pub const BLEND_COUNT: u8 = 16;

    /// The payload's head: `[count u8][0 u8][0 u16]`.
    pub const HEAD: usize = 4;
    /// A primitive's head: `[op u8][in u8][in2 u8][result u8][space u8][0
    /// u8][len u16][subregion rect]`, then `len` parameter bytes.
    pub const PRIMITIVE: usize = 24;
    /// Bytes of a COMPONENT_TRANSFER's tables: 256 a channel, r g b a.
    pub const TABLES: usize = 1024;

    /// Primitive head offsets.
    pub const AT_OP: usize = 0;
    pub const AT_IN: usize = 1;
    pub const AT_IN2: usize = 2;
    pub const AT_RESULT: usize = 3;
    pub const AT_SPACE: usize = 4;
    pub const AT_RESERVED: usize = 5;
    pub const AT_LEN: usize = 6;
    pub const AT_SUBREGION: usize = 8;

    /// The most primitives a program holds.
    pub const PRIMITIVES_MAX: u8 = 16;
    /// The most result slots: a result names `0..RESULTS_MAX`.
    pub const RESULTS_MAX: u8 = 8;
    /// The most bytes of a FILTER payload: what a consumer copies and keeps
    /// from FILTER to LAYER_END.
    pub const PROGRAM_MAX: usize = 4096;
    /// The widest blur, fx in device pixels (64 pixels).
    pub const SIGMA_MAX: i32 = 64 * 64;
    /// The widest MORPHOLOGY radius, whole pixels.
    pub const RADIUS_MAX: u16 = 256;
    /// The most inputs of a MERGE.
    pub const MERGE_MAX: u8 = 8;
    /// A blur halves its axis while sigma is above this, fx (2 pixels).
    pub const BLUR_HALVE_ABOVE: i32 = 128;
    /// The most halvings of a blur.
    pub const BLUR_SCALES_MAX: u32 = 6;

    /// An sRGB-encoded channel in linear light, both 0..=255: `round(255 ×
    /// lin(v / 255))`, the sRGB transfer function's inverse.
    pub const TO_LINEAR: [u8; 256] = [
        0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3,
        3, 3, 4, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 8, 8, 8, 8, 9, 9, 9, 10, 10, 10, 11,
        11, 12, 12, 12, 13, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 17, 18, 18, 19, 19, 20, 20, 21,
        22, 22, 23, 23, 24, 24, 25, 25, 26, 27, 27, 28, 29, 29, 30, 30, 31, 32, 32, 33, 34, 35, 35,
        36, 37, 37, 38, 39, 40, 41, 41, 42, 43, 44, 45, 45, 46, 47, 48, 49, 50, 51, 51, 52, 53, 54,
        55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 76, 77, 78,
        79, 80, 81, 82, 84, 85, 86, 87, 88, 90, 91, 92, 93, 95, 96, 97, 99, 100, 101, 103, 104,
        105, 107, 108, 109, 111, 112, 114, 115, 116, 118, 119, 121, 122, 124, 125, 127, 128, 130,
        131, 133, 134, 136, 138, 139, 141, 142, 144, 146, 147, 149, 151, 152, 154, 156, 157, 159,
        161, 163, 164, 166, 168, 170, 171, 173, 175, 177, 179, 181, 183, 184, 186, 188, 190, 192,
        194, 196, 198, 200, 202, 204, 206, 208, 210, 212, 214, 216, 218, 220, 222, 224, 226, 229,
        231, 233, 235, 237, 239, 242, 244, 246, 248, 250, 253, 255,
    ];

    /// A linear-light channel sRGB-encoded, both 0..=255: `round(255 ×
    /// srgb(v / 255))`.
    pub const TO_SRGB: [u8; 256] = [
        0, 13, 22, 28, 34, 38, 42, 46, 50, 53, 56, 59, 61, 64, 66, 69, 71, 73, 75, 77, 79, 81, 83,
        85, 86, 88, 90, 92, 93, 95, 96, 98, 99, 101, 102, 104, 105, 106, 108, 109, 110, 112, 113,
        114, 115, 117, 118, 119, 120, 121, 122, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133,
        134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 148, 149, 150,
        151, 152, 153, 154, 155, 155, 156, 157, 158, 159, 159, 160, 161, 162, 163, 163, 164, 165,
        166, 167, 167, 168, 169, 170, 170, 171, 172, 173, 173, 174, 175, 175, 176, 177, 178, 178,
        179, 180, 180, 181, 182, 182, 183, 184, 185, 185, 186, 187, 187, 188, 189, 189, 190, 190,
        191, 192, 192, 193, 194, 194, 195, 196, 196, 197, 197, 198, 199, 199, 200, 200, 201, 202,
        202, 203, 203, 204, 205, 205, 206, 206, 207, 208, 208, 209, 209, 210, 210, 211, 212, 212,
        213, 213, 214, 214, 215, 215, 216, 216, 217, 218, 218, 219, 219, 220, 220, 221, 221, 222,
        222, 223, 223, 224, 224, 225, 226, 226, 227, 227, 228, 228, 229, 229, 230, 230, 231, 231,
        232, 232, 233, 233, 234, 234, 235, 235, 236, 236, 237, 237, 238, 238, 238, 239, 239, 240,
        240, 241, 241, 242, 242, 243, 243, 244, 244, 245, 245, 246, 246, 246, 247, 247, 248, 248,
        249, 249, 250, 250, 251, 251, 251, 252, 252, 253, 253, 254, 254, 255, 255,
    ];

    /// The parameter bytes `op` takes; `None` for MERGE, whose length is
    /// its count's.
    pub const fn params_len(op: u8) -> Option<usize> {
        Some(match op {
            BLUR | OFFSET | FLOOD | MORPHOLOGY => 8,
            COLOR_MATRIX => 80,
            COMPOSITE => 20,
            COMPONENT_TRANSFER => TABLES,
            BLEND => 4,
            TILE => 0,
            _ => return None,
        })
    }

    /// The halvings a blur of `sigma` (fx) takes: the least `k` with
    /// `sigma >> k` at most `BLUR_HALVE_ABOVE`, at most `BLUR_SCALES_MAX`.
    pub const fn blur_scale(sigma: i32) -> u32 {
        let mut k = 0;
        while k < BLUR_SCALES_MAX && (sigma >> k) > BLUR_HALVE_ABOVE {
            k += 1;
        }
        k
    }

    /// The kernel radius, in cells of `2^blur_scale(sigma)` pixels, of a
    /// blur of `sigma`: `(3 s + 63) >> 6` with `s = sigma >> k`.
    pub const fn blur_cells(sigma: i32) -> u32 {
        let s = (sigma >> blur_scale(sigma)) as u32;
        (3 * s + 63) >> 6
    }

    /// How far, in whole pixels, a blur of `sigma` reads: `(n + 2) << k`,
    /// 0 for no blur.
    pub const fn blur_reach(sigma: i32) -> u32 {
        if sigma <= 0 {
            return 0;
        }
        (blur_cells(sigma) + 2) << blur_scale(sigma)
    }

    /// `d` fx as whole pixels: `(d + 32) >> 6`.
    pub const fn whole(d: i32) -> i32 {
        ((d as i64 + 32) >> 6) as i32
    }

    /// One primitive of a program.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Primitive<'a> {
        pub op: u8,
        pub input: u8,
        pub input2: u8,
        pub result: u8,
        /// `SPACE_LINEAR`.
        pub linear: bool,
        /// Device fx.
        pub subregion: Rect,
        params: &'a [u8],
    }

    impl<'a> Primitive<'a> {
        /// Parameter `i32` number `n`.
        pub fn i32_at(&self, n: usize) -> i32 {
            self.params
                .get(4 * n..4 * n + 4)
                .map_or(0, |b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        }

        /// Parameter byte `n`.
        pub fn byte(&self, n: usize) -> u8 {
            self.params.get(n).copied().unwrap_or(0)
        }

        /// The `u16` at parameter byte `n`.
        pub fn u16_at(&self, n: usize) -> u16 {
            self.params
                .get(n..n + 2)
                .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
        }

        /// A COMPONENT_TRANSFER's table for channel `c` (r, g, b, a).
        pub fn table(&self, c: usize) -> &'a [u8] {
            self.params.get(256 * c..256 * c + 256).unwrap_or(&[])
        }

        /// A MERGE's inputs.
        pub fn merged(&self) -> &'a [u8] {
            let n = usize::from(self.byte(0));
            self.params.get(4..4 + n).unwrap_or(&[])
        }

        /// The parameter bytes.
        pub fn params(&self) -> &'a [u8] {
            self.params
        }
    }

    /// A FILTER payload: a checked program.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Program<'a> {
        bytes: &'a [u8],
    }

    /// Whether `input` names a source or a slot `written` holds.
    fn readable(input: u8, written: u8) -> bool {
        input == SOURCE_GRAPHIC
            || input == SOURCE_ALPHA
            || (input < RESULTS_MAX && written & (1 << input) != 0)
    }

    /// A subregion's whole pixels, rounded out: `[x0, y0, x1, y1]`.
    pub fn pixels(r: &Rect) -> [i64; 4] {
        let x0 = i64::from(r.x);
        let y0 = i64::from(r.y);
        let x1 = x0 + i64::from(r.w);
        let y1 = y0 + i64::from(r.h);
        [x0 >> 6, y0 >> 6, (x1 + 63) >> 6, (y1 + 63) >> 6]
    }

    impl<'a> Program<'a> {
        /// The program in `bytes`, a FILTER payload, every check of the
        /// FILTERS rule applied.
        pub fn parse(bytes: &'a [u8]) -> Result<Self, Fault> {
            if bytes.len() < HEAD || bytes.len() > PROGRAM_MAX {
                return Err(Fault::BadLen);
            }
            if bytes[1] != 0 || le::read_u16(bytes, 2) != 0 {
                return Err(Fault::Reserved);
            }
            let count = bytes[0];
            if count == 0 || count > PRIMITIVES_MAX {
                return Err(Fault::BadValue);
            }
            let program = Program { bytes };
            let mut written = 0u8;
            let mut at = HEAD;
            for _ in 0..count {
                let head = bytes.get(at..at + PRIMITIVE).ok_or(Fault::BadLen)?;
                let op = head[AT_OP];
                if op >= OP_COUNT || head[AT_SPACE] > SPACE_LINEAR {
                    return Err(Fault::BadValue);
                }
                if head[AT_RESERVED] != 0 {
                    return Err(Fault::Reserved);
                }
                let len = usize::from(le::read_u16(head, AT_LEN));
                let params = bytes
                    .get(at + PRIMITIVE..at + PRIMITIVE + len)
                    .ok_or(Fault::BadLen)?;
                let want = match params_len(op) {
                    Some(n) => n,
                    None => HEAD + usize::from(params.first().copied().unwrap_or(0)),
                };
                if len != want {
                    return Err(Fault::BadLen);
                }
                let r = Rect {
                    x: le::read_i32(head, AT_SUBREGION),
                    y: le::read_i32(head, AT_SUBREGION + 4),
                    w: le::read_i32(head, AT_SUBREGION + 8),
                    h: le::read_i32(head, AT_SUBREGION + 12),
                };
                let fits = |a: i32, b: i32| a.checked_add(b).is_some();
                if r.w < 0 || r.h < 0 || !fits(r.x, r.w) || !fits(r.y, r.h) {
                    return Err(Fault::BadGeometry);
                }
                let p = Primitive {
                    op,
                    input: head[AT_IN],
                    input2: head[AT_IN2],
                    result: head[AT_RESULT],
                    linear: head[AT_SPACE] == SPACE_LINEAR,
                    subregion: r,
                    params,
                };
                check(&p, written)?;
                written |= 1 << p.result;
                at += PRIMITIVE + len;
            }
            if at != bytes.len() {
                return Err(Fault::BadLen);
            }
            Ok(program)
        }

        /// The payload.
        pub fn bytes(&self) -> &'a [u8] {
            self.bytes
        }

        /// Its primitives, in order.
        pub fn primitives(&self) -> Primitives<'a> {
            Primitives {
                bytes: self.bytes,
                at: HEAD,
                left: self.bytes.first().copied().unwrap_or(0),
            }
        }

        /// The result slots it writes: one past the highest.
        pub fn results(&self) -> u8 {
            self.primitives().map(|p| p.result + 1).max().unwrap_or(0)
        }

        /// How far, in whole pixels, any output pixel reads, the sum of its
        /// primitives': BLUR `blur_reach` of the larger sigma, OFFSET the
        /// larger distance, MORPHOLOGY the larger radius, TILE the larger
        /// side of the box of its subregion and its input's; 0 otherwise.
        pub fn reach(&self) -> u32 {
            let mut boxes = [[0i64; 4]; RESULTS_MAX as usize];
            let mut total = 0u32;
            for p in self.primitives() {
                let own = match p.op {
                    BLUR => blur_reach(p.i32_at(0).max(p.i32_at(1))),
                    OFFSET => whole(p.i32_at(0))
                        .unsigned_abs()
                        .max(whole(p.i32_at(1)).unsigned_abs()),
                    MORPHOLOGY => u32::from(p.u16_at(4).max(p.u16_at(6))),
                    TILE => {
                        let a = pixels(&p.subregion);
                        let b = boxes[usize::from(p.input) % boxes.len()];
                        let w = a[2].max(b[2]) - a[0].min(b[0]);
                        let h = a[3].max(b[3]) - a[1].min(b[1]);
                        u32::try_from(w.max(h)).unwrap_or(u32::MAX)
                    }
                    _ => 0,
                };
                if let Some(slot) = boxes.get_mut(usize::from(p.result)) {
                    *slot = pixels(&p.subregion);
                }
                total = total.saturating_add(own);
            }
            total
        }
    }

    /// The checks of one primitive, `written` the slots before it.
    fn check(p: &Primitive<'_>, written: u8) -> Result<(), Fault> {
        if p.result >= RESULTS_MAX {
            return Err(Fault::BadValue);
        }
        let reads = matches!(
            p.op,
            BLUR | OFFSET
                | COLOR_MATRIX
                | COMPOSITE
                | COMPONENT_TRANSFER
                | MORPHOLOGY
                | BLEND
                | TILE
        );
        let reads2 = matches!(p.op, COMPOSITE | BLEND);
        if reads && !readable(p.input, written) {
            return Err(Fault::BadValue);
        }
        if !reads && p.input != 0 {
            return Err(Fault::Reserved);
        }
        if reads2 && !readable(p.input2, written) {
            return Err(Fault::BadValue);
        }
        if !reads2 && p.input2 != 0 {
            return Err(Fault::Reserved);
        }
        let zero = |from: usize, to: usize| p.params[from..to].iter().all(|&b| b == 0);
        match p.op {
            BLUR => {
                let sigma = |v: i32| (0..=SIGMA_MAX).contains(&v);
                if !sigma(p.i32_at(0)) || !sigma(p.i32_at(1)) {
                    return Err(Fault::BadGeometry);
                }
            }
            OFFSET => {
                let near = |v: i32| v.unsigned_abs() <= PATH_COORD_MAX as u32;
                if !near(p.i32_at(0)) || !near(p.i32_at(1)) {
                    return Err(Fault::BadGeometry);
                }
            }
            FLOOD => {
                let current = p.byte(4);
                if current > 1 {
                    return Err(Fault::BadValue);
                }
                if !zero(5, 8) || (current == 1 && !zero(0, 4)) {
                    return Err(Fault::Reserved);
                }
            }
            COMPOSITE => {
                if p.byte(0) > ARITHMETIC {
                    return Err(Fault::BadValue);
                }
                if !zero(1, 4) || (p.byte(0) != ARITHMETIC && !zero(4, 20)) {
                    return Err(Fault::Reserved);
                }
            }
            MERGE => {
                let n = p.byte(0);
                if n == 0 || n > MERGE_MAX {
                    return Err(Fault::BadValue);
                }
                if !zero(1, 4) {
                    return Err(Fault::Reserved);
                }
                if !p.merged().iter().all(|&i| readable(i, written)) {
                    return Err(Fault::BadValue);
                }
            }
            MORPHOLOGY => {
                if p.byte(0) > DILATE {
                    return Err(Fault::BadValue);
                }
                if !zero(1, 4) {
                    return Err(Fault::Reserved);
                }
                if p.u16_at(4) > RADIUS_MAX || p.u16_at(6) > RADIUS_MAX {
                    return Err(Fault::BadGeometry);
                }
            }
            BLEND => {
                if p.byte(0) >= BLEND_COUNT {
                    return Err(Fault::BadValue);
                }
                if !zero(1, 4) {
                    return Err(Fault::Reserved);
                }
            }
            TILE => {
                if p.input >= RESULTS_MAX {
                    return Err(Fault::BadValue);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// A program's primitives, in order.
    pub struct Primitives<'a> {
        bytes: &'a [u8],
        at: usize,
        left: u8,
    }

    impl<'a> Iterator for Primitives<'a> {
        type Item = Primitive<'a>;

        fn next(&mut self) -> Option<Primitive<'a>> {
            if self.left == 0 {
                return None;
            }
            let head = self.bytes.get(self.at..self.at + PRIMITIVE)?;
            let len = usize::from(le::read_u16(head, AT_LEN));
            let params = self
                .bytes
                .get(self.at + PRIMITIVE..self.at + PRIMITIVE + len)?;
            let p = Primitive {
                op: head[AT_OP],
                input: head[AT_IN],
                input2: head[AT_IN2],
                result: head[AT_RESULT],
                linear: head[AT_SPACE] == SPACE_LINEAR,
                subregion: Rect {
                    x: le::read_i32(head, AT_SUBREGION),
                    y: le::read_i32(head, AT_SUBREGION + 4),
                    w: le::read_i32(head, AT_SUBREGION + 8),
                    h: le::read_i32(head, AT_SUBREGION + 12),
                },
                params,
            };
            self.at += PRIMITIVE + len;
            self.left -= 1;
            Some(p)
        }
    }

    /// Write a program's head for `count` primitives at the front of `out`:
    /// `HEAD` bytes, `None` when `out` is shorter.
    pub fn put_head(out: &mut [u8], count: u8) -> Option<usize> {
        let head = out.get_mut(..HEAD)?;
        head.copy_from_slice(&[count, 0, 0, 0]);
        Some(HEAD)
    }

    /// Write one primitive at the front of `out`: its head then `params`,
    /// `None` when `out` is shorter or `params` longer than a `u16`.
    pub fn put_primitive(
        out: &mut [u8],
        (op, input, input2, result): (u8, u8, u8, u8),
        linear: bool,
        subregion: &Rect,
        params: &[u8],
    ) -> Option<usize> {
        let len = u16::try_from(params.len()).ok()?;
        let total = PRIMITIVE + params.len();
        let out = out.get_mut(..total)?;
        out[AT_OP] = op;
        out[AT_IN] = input;
        out[AT_IN2] = input2;
        out[AT_RESULT] = result;
        out[AT_SPACE] = if linear { SPACE_LINEAR } else { SPACE_SRGB };
        out[AT_RESERVED] = 0;
        out[AT_LEN..AT_LEN + 2].copy_from_slice(&len.to_le_bytes());
        for (i, v) in [subregion.x, subregion.y, subregion.w, subregion.h]
            .into_iter()
            .enumerate()
        {
            let at = AT_SUBREGION + 4 * i;
            out[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        out[PRIMITIVE..].copy_from_slice(params);
        Some(total)
    }
}

/// The conformance vector file: one stream, what it draws with, and the
/// SHA-256 of what a conforming rasteriser produces from it.
///
/// ```text
///   [0..4]    magic     MAGIC
///   [4]       surfaces  u8   raster inputs that follow
///   [5]       blobs     u8   held byte strings that follow
///   [6..8]    0         u16
///   [8..12]   stream    u32  bytes of the draw stream
///   [12..44]  rgb565    the SHA-256 of the output as RGB565
///   [44..76]  rgba8     the SHA-256 of the output as RGBA8
///   then, per surface, one `video_raster` record: a whole-surface region
///   (its committed frame; input `i` is the `i`th)
///   then, per blob, [len u32][bytes]: what RES_REF digests resolve
///   against
///   then the stream
/// ```
///
/// The output is the whole surface after the stream's last COMMIT, drawn
/// from opaque black, rows top to bottom: RGB565 as little-endian `u16`s,
/// RGBA8 as bytes red, green, blue, alpha.
pub mod vector {
    use super::super::video_raster;
    use crate::wire::le;

    /// The first four bytes of a vector file.
    pub const MAGIC: [u8; 4] = *b"VDV1";
    /// Bytes before the surfaces.
    pub const HEADER: usize = 76;

    pub const OFF_SURFACES: usize = 4;
    pub const OFF_BLOBS: usize = 5;
    pub const OFF_RESERVED: usize = 6;
    pub const OFF_STREAM_LEN: usize = 8;
    pub const OFF_RGB565: usize = 12;
    pub const OFF_RGBA8: usize = 44;

    /// A decoded vector, borrowing from the file's bytes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Vector<'a> {
        pub surfaces: u8,
        pub blobs: u8,
        pub rgb565: [u8; 32],
        pub rgba8: [u8; 32],
        /// The draw stream.
        pub stream: &'a [u8],
        /// The surfaces, then the blobs.
        inputs: &'a [u8],
    }

    /// The length of the surface record at the front of `b`.
    fn surface_len(b: &[u8]) -> Option<usize> {
        let h = video_raster::Header::decode(b).ok()?;
        if h.x != 0 || h.y != 0 || h.w != h.surface_w || h.h != h.surface_h || !h.is_last() {
            return None;
        }
        usize::try_from(h.record_len()).ok()
    }

    impl<'a> Vector<'a> {
        /// Read a vector file. `None` unless every part is whole and the
        /// parts fill the file exactly.
        pub fn decode(file: &'a [u8]) -> Option<Vector<'a>> {
            if file.get(..4)? != MAGIC || file.get(OFF_RESERVED..OFF_RESERVED + 2)? != [0, 0] {
                return None;
            }
            let surfaces = *file.get(OFF_SURFACES)?;
            let blobs = *file.get(OFF_BLOBS)?;
            let stream_len = le::u32_at(file, OFF_STREAM_LEN)? as usize;
            let mut rgb565 = [0u8; 32];
            let mut rgba8 = [0u8; 32];
            rgb565.copy_from_slice(file.get(OFF_RGB565..OFF_RGB565 + 32)?);
            rgba8.copy_from_slice(file.get(OFF_RGBA8..OFF_RGBA8 + 32)?);
            let body = file.get(HEADER..)?;
            let mut at = 0usize;
            for _ in 0..surfaces {
                at = at.checked_add(surface_len(body.get(at..)?)?)?;
            }
            for _ in 0..blobs {
                let len = le::u32_at(body, at)? as usize;
                at = at.checked_add(4)?.checked_add(len)?;
            }
            let inputs = body.get(..at)?;
            let stream = body.get(at..)?;
            if stream.len() != stream_len {
                return None;
            }
            Some(Vector {
                surfaces,
                blobs,
                rgb565,
                rgba8,
                stream,
                inputs,
            })
        }

        /// Surface input `i`: its header and its pixels.
        pub fn surface(&self, i: u8) -> Option<(video_raster::Header, &'a [u8])> {
            if i >= self.surfaces {
                return None;
            }
            let mut at = 0usize;
            for _ in 0..i {
                at += surface_len(&self.inputs[at..])?;
            }
            let rest = &self.inputs[at..];
            let header = video_raster::Header::decode(rest).ok()?;
            let len = surface_len(rest)?;
            Some((header, &rest[video_raster::HEADER..len]))
        }

        /// Blob `i`.
        pub fn blob(&self, i: u8) -> Option<&'a [u8]> {
            if i >= self.blobs {
                return None;
            }
            let mut at = 0usize;
            for _ in 0..self.surfaces {
                at += surface_len(&self.inputs[at..])?;
            }
            for _ in 0..i {
                at += 4 + le::u32_at(self.inputs, at)? as usize;
            }
            let len = le::u32_at(self.inputs, at)? as usize;
            self.inputs.get(at + 4..at + 4 + len)
        }
    }

    /// Write a vector file's header. The caller appends each surface (a
    /// `video_raster` header from `Header::whole` and its pixels), each
    /// blob behind its `u32` length, and the stream. `None` when `out` is
    /// too small.
    pub fn write_header(
        out: &mut [u8],
        surfaces: u8,
        blobs: u8,
        stream_len: u32,
        rgb565: &[u8; 32],
        rgba8: &[u8; 32],
    ) -> Option<usize> {
        let out = out.get_mut(..HEADER)?;
        out[..4].copy_from_slice(&MAGIC);
        out[OFF_SURFACES] = surfaces;
        out[OFF_BLOBS] = blobs;
        out[OFF_RESERVED] = 0;
        out[OFF_RESERVED + 1] = 0;
        out[OFF_STREAM_LEN..OFF_STREAM_LEN + 4].copy_from_slice(&stream_len.to_le_bytes());
        out[OFF_RGB565..OFF_RGB565 + 32].copy_from_slice(rgb565);
        out[OFF_RGBA8..OFF_RGBA8 + 32].copy_from_slice(rgba8);
        Some(HEADER)
    }

    const _: () = assert!(OFF_SURFACES == 4);
    const _: () = assert!(OFF_SURFACES + 1 == OFF_BLOBS);
    const _: () = assert!(OFF_BLOBS + 1 == OFF_RESERVED);
    const _: () = assert!(OFF_RESERVED + 2 == OFF_STREAM_LEN);
    const _: () = assert!(OFF_STREAM_LEN + 4 == OFF_RGB565);
    const _: () = assert!(OFF_RGB565 + 32 == OFF_RGBA8);
    const _: () = assert!(OFF_RGBA8 + 32 == HEADER);
}

// Every fixed length is the sum of its fields, and every offset follows the
// field before it.
const _: () = assert!(off::STREAM_WIDTH == 0);
const _: () = assert!(off::STREAM_WIDTH + 2 == off::STREAM_HEIGHT);
const _: () = assert!(off::STREAM_HEIGHT + 2 == off::STREAM_BAND_ROWS);
const _: () = assert!(off::STREAM_BAND_ROWS + 2 == off::STREAM_MAX_DEPTH);
const _: () = assert!(off::STREAM_MAX_DEPTH + 1 == off::STREAM_RESERVED);
const _: () = assert!(off::STREAM_RESERVED + 1 == off::STREAM_MAX_RESOURCES);
const _: () = assert!(off::STREAM_MAX_RESOURCES + 2 == off::STREAM_RESOURCE_BYTES);
const _: () = assert!(off::STREAM_RESOURCE_BYTES + 4 == off::STREAM_GENERATION);
const _: () = assert!(off::STREAM_GENERATION + 4 == STREAM_LEN);
const _: () = assert!(off::RES_ID == 0);
const _: () = assert!(off::RES_ID + 2 == off::RES_KIND);
const _: () = assert!(off::RES_KIND + 1 == off::RES_FORMAT);
const _: () = assert!(off::RES_FORMAT + 1 == off::RES_TOTAL_LEN);
const _: () = assert!(off::RES_TOTAL_LEN == off::RES_SELECTOR);
const _: () = assert!(off::RES_TOTAL_LEN + 4 == off::RES_DIGEST);
const _: () = assert!(off::RES_DIGEST + 32 == RES_DEF_FIXED);
const _: () = assert!(off::RES_DIGEST + 32 == RES_REF_LEN);
const _: () = assert!(off::RES_PIXMAP_WIDTH == RES_DEF_FIXED);
const _: () = assert!(off::RES_PIXMAP_WIDTH + 2 == off::RES_PIXMAP_HEIGHT);
const _: () = assert!(off::RES_PIXMAP_HEIGHT + 2 == RES_DEF_PIXMAP_LEN);
const _: () = assert!(off::RES_ID + 2 == RES_DROP_LEN);
const _: () = assert!(off::RES_DATA_ID == 0);
const _: () = assert!(off::RES_DATA_ID + 2 == off::RES_DATA_OFFSET);
const _: () = assert!(off::RES_DATA_OFFSET + 4 == off::RES_DATA_BYTES);
const _: () = assert!(off::RES_DATA_BYTES == RES_DATA_FIXED);
const _: () = assert!(off::FRAME_GENERATION == 0);
const _: () = assert!(off::FRAME_GENERATION + 4 == off::FRAME_REVISION);
const _: () = assert!(off::FRAME_REVISION + 4 == off::FRAME_DAMAGE);
const _: () = assert!(off::FRAME_DAMAGE + 8 == FRAME_LEN);
const _: () = assert!(off::BAND_Y == 0);
const _: () = assert!(off::BAND_Y + 2 == off::BAND_ROWS);
const _: () = assert!(off::BAND_ROWS + 2 == BAND_LEN);
const _: () = assert!(off::RECT == 0);
const _: () = assert!(off::RECT + 16 == CLIP_RECT_LEN);
const _: () = assert!(off::RECT + 16 == off::RADII);
const _: () = assert!(off::RADII + 32 == CLIP_RRECT_LEN);
const _: () = assert!(off::RECT + 16 == off::FILL_RECT_COLOUR);
const _: () = assert!(off::FILL_RECT_COLOUR + 4 == FILL_RECT_LEN);
const _: () = assert!(off::RADII + 32 == off::FILL_RRECT_COLOUR);
const _: () = assert!(off::FILL_RRECT_COLOUR + 4 == FILL_RRECT_LEN);
const _: () = assert!(off::RADII + 32 == off::BORDER_WIDTHS);
const _: () = assert!(off::BORDER_WIDTHS + 16 == off::BORDER_COLOURS);
const _: () = assert!(off::BORDER_COLOURS + 16 == BORDER_LEN);
const _: () = assert!(off::PIXMAP_ID == 0);
const _: () = assert!(off::PIXMAP_ID + 2 == off::PIXMAP_FILTER);
const _: () = assert!(off::PIXMAP_FILTER + 1 == off::PIXMAP_RESERVED);
const _: () = assert!(off::PIXMAP_RESERVED + 1 == off::PIXMAP_SRC);
const _: () = assert!(off::PIXMAP_SRC + 8 == off::PIXMAP_DST);
const _: () = assert!(off::PIXMAP_DST + 16 == PIXMAP_LEN);
const _: () = assert!(off::GLYPHS_RES == 0);
const _: () = assert!(off::GLYPHS_RES + 2 == off::GLYPHS_COUNT);
const _: () = assert!(off::GLYPHS_COUNT + 2 == off::GLYPHS_COLOUR);
const _: () = assert!(off::GLYPHS_COLOUR + 4 == off::GLYPHS_X);
const _: () = assert!(off::GLYPHS_X + 4 == off::GLYPHS_Y);
const _: () = assert!(off::GLYPHS_Y + 4 == off::GLYPHS_ENTRIES);
const _: () = assert!(off::GLYPHS_ENTRIES == GLYPHS_FIXED);
const _: () = assert!(off::SURFACE_INPUT == 0);
const _: () = assert!(off::SURFACE_INPUT + 1 == off::SURFACE_FILTER);
const _: () = assert!(off::SURFACE_FILTER + 1 == off::SURFACE_RESERVED);
const _: () = assert!(off::SURFACE_RESERVED + 2 == off::SURFACE_SRC);
const _: () = assert!(off::SURFACE_SRC + 8 == off::SURFACE_DST);
const _: () = assert!(off::SURFACE_DST + 16 == SURFACE_LEN);
const _: () = assert!(TRANSLATE_LEN == 8 && COMMIT_LEN == 4);
const _: () = assert!(GLYPHS_FIXED + GLYPHS_MAX * GLYPH_ENTRY <= u16::MAX as usize);
const _: () = assert!(GLYPH_FORMAT_COUNT <= 8 && PIXMAP_FORMAT_COUNT <= 8);
const _: () = assert!(off::PATH_ID + 2 == off::PATH_RULE);
const _: () = assert!(off::PATH_RULE == off::PATH_JOIN);
const _: () = assert!(off::PATH_RULE + 1 == off::PATH_RESERVED);
const _: () = assert!(off::PATH_RESERVED == off::PATH_CAP);
const _: () = assert!(off::PATH_CAP + 1 == off::PATH_COLOUR);
const _: () = assert!(off::PATH_COLOUR + 4 == off::PATH_TRANSFORM);
const _: () = assert!(off::PATH_TRANSFORM + TRANSFORM_LEN == FILL_PATH_LEN);
const _: () = assert!(FILL_PATH_LEN == off::STROKE_WIDTH);
const _: () = assert!(off::STROKE_WIDTH + 4 == off::STROKE_MITER);
const _: () = assert!(off::STROKE_MITER + 2 == off::STROKE_RESERVED);
const _: () = assert!(off::STROKE_RESERVED + 2 == STROKE_PATH_LEN);
const _: () = assert!(off::PICTURE_RES + 2 == off::PICTURE_RESERVED);
const _: () = assert!(off::PICTURE_RESERVED + 2 == off::PICTURE_ENTRY);
const _: () = assert!(off::PICTURE_ENTRY + 4 == off::PICTURE_DST);
const _: () = assert!(off::PICTURE_DST + 16 == off::PICTURE_COLOUR);
const _: () = assert!(off::PICTURE_COLOUR + 4 == PICTURE_LEN);
const _: () = assert!(path::OFF_Y1 + 4 == path::OFF_COMMANDS);
const _: () = assert!(path::OFF_EDGES + 4 == path::HEADER);
const _: () = assert!((OP_COUNT as u32) <= u64::BITS);
const _: () = assert!(off::ALPHA_VALUE + 1 == off::ALPHA_RESERVED);
const _: () = assert!(off::ALPHA_RESERVED + 3 == ALPHA_LEN);
const _: () = assert!(off::PAINT_KIND + 1 == off::PAINT_EXTEND);
const _: () = assert!(off::PAINT_EXTEND + 1 == off::PAINT_FLAGS);
const _: () = assert!(off::PAINT_FLAGS + 1 == off::PAINT_STOPS);
const _: () = assert!(off::PAINT_STOPS + 1 == off::PAINT_TRANSFORM);
const _: () = assert!(off::PAINT_TRANSFORM + TRANSFORM_LEN == off::PAINT_GEOMETRY);
const _: () = assert!(off::PAINT_GEOMETRY + PAINT_GEOMETRY == off::PAINT_STOP_ENTRIES);
const _: () = assert!(off::PAINT_STOP_ENTRIES == PAINT_FIXED);
const _: () = assert!(off::STOP_OFFSET + 4 == off::STOP_KIND);
const _: () = assert!(off::STOP_KIND + 1 == off::STOP_RESERVED);
const _: () = assert!(off::STOP_RESERVED + 1 == off::STOP_INDEX);
const _: () = assert!(off::STOP_INDEX + 2 == off::STOP_COLOUR);
const _: () = assert!(off::STOP_COLOUR + 4 == PAINT_STOP);
const _: () = assert!(off::PATTERN_RES + 2 == off::PATTERN_FILTER);
const _: () = assert!(off::PATTERN_FILTER + 1 == off::PATTERN_RESERVED);
const _: () = assert!(off::PATTERN_RESERVED + 1 == off::PATTERN_TILE);
const _: () = assert!(off::PATTERN_TILE + 8 <= PAINT_GEOMETRY);
const _: () = assert!(off::PALETTE_INDEX + 2 == off::PALETTE_RESERVED);
const _: () = assert!(off::PALETTE_RESERVED + 2 == PALETTE_LEN);
const _: () = assert!(off::CLIP_PATH_ID + 2 == off::CLIP_PATH_RULE);
const _: () = assert!(off::CLIP_PATH_RULE + 1 == off::CLIP_PATH_RESERVED);
const _: () = assert!(off::CLIP_PATH_RESERVED + 1 == off::CLIP_PATH_TRANSFORM);
const _: () = assert!(off::CLIP_PATH_TRANSFORM + TRANSFORM_LEN == CLIP_PATH_LEN);
const _: () = assert!(off::LAYER_BOUNDS + 16 == off::LAYER_ALPHA);
const _: () = assert!(off::LAYER_ALPHA + 1 == off::LAYER_BLEND);
const _: () = assert!(off::LAYER_BLEND + 1 == off::LAYER_KIND);
const _: () = assert!(off::LAYER_KIND + 1 == off::LAYER_RESERVED);
const _: () = assert!(off::LAYER_RESERVED + 1 == LAYER_BEGIN_LEN);
const _: () = assert!(off::RADII + 32 == off::SHADOW_SIGMA);
const _: () = assert!(off::SHADOW_SIGMA + 4 == off::SHADOW_SPREAD);
const _: () = assert!(off::SHADOW_SPREAD + 4 == off::SHADOW_COLOUR);
const _: () = assert!(off::SHADOW_COLOUR + 4 == off::SHADOW_INSET);
const _: () = assert!(off::SHADOW_INSET + 1 == off::SHADOW_RESERVED);
const _: () = assert!(off::SHADOW_RESERVED + 3 == SHADOW_RRECT_LEN);
const _: () = assert!(off::ARC_CENTRE + 8 == off::ARC_INNER);
const _: () = assert!(off::ARC_INNER + 8 == off::ARC_OUTER);
const _: () = assert!(off::ARC_OUTER + 8 == off::ARC_FROM);
const _: () = assert!(off::ARC_FROM + 8 == off::ARC_TO);
const _: () = assert!(off::ARC_TO + 8 == off::ARC_COLOUR);
const _: () = assert!(off::ARC_COLOUR + 4 == FILL_ARC_BAND_LEN);
const _: () = assert!(STROKE_PATH_LEN == off::DASH_OFFSET);
const _: () = assert!(off::DASH_OFFSET + 4 == off::DASH_COUNT);
const _: () = assert!(off::DASH_COUNT + 2 == off::DASH_RESERVED);
const _: () = assert!(off::DASH_RESERVED + 2 == off::DASH_LENGTHS);
const _: () = assert!(off::DASH_LENGTHS == STROKE_PATH_DASHED_FIXED);
const _: () = assert!(STROKE_PATH_DASHED_FIXED + DASH_MAX * DASH_LENGTH <= u16::MAX as usize);
const _: () = assert!(PAINT_FIXED + (u8::MAX as usize) * PAINT_STOP <= u16::MAX as usize);
