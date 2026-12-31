//! A copy into part of a picture changes the texels it names and no others.
//!
//! Mesa's V3D driver has three ways of doing more, or something else:
//!
//! - It draws a copy in squares, 64 x 64 texels or half that, and in groups of
//!   squares once a picture has 256 of them. A part made of whole squares it
//!   takes for one that needs nothing of what was there, and writes the whole
//!   groups. An atlas is that large, and its pictures lie on the squares.
//! - A part that begins at the origin, from a buffer laid out like the whole
//!   picture, it copies whole.
//! - A part of a slice of a volume, from a buffer, it puts in the first slice.
//!   What clears a new volume is made of such parts too.
//!
//! And wgpu, with any driver, clears a volume before its first read, over
//! whatever its later slices were given, if nothing has written its first.

use super::*;

/// Where a copy comes from.
#[derive(Clone, Copy, Debug)]
enum Origin {
    /// A buffer that says how tall the part is.
    Buffer,
    /// A buffer that says how tall the whole picture is.
    Laid,
    Texture,
}

const ALL: [Origin; 3] = [Origin::Buffer, Origin::Laid, Origin::Texture];

/// `[x, y, width, height]` in texels.
type Part = [u32; 4];

/// Bytes no two rows, and hardly two texels, of which are alike.
fn noise(len: usize, seed: u32) -> Vec<u8> {
    let mut s = seed;
    (0..len)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            (s >> 24) as u8
        })
        .collect()
}

/// A texture, one mip level of one layer or slice of which is copied into,
/// and two pictures of that level's size: the one it holds before, and the
/// one the copies are parts of.
struct Canvas {
    ids: Ids,
    width: u32,
    height: u32,
    /// The layer or slice.
    layer: u32,
    texel: usize,
    before: Vec<u8>,
    after: Vec<u8>,
    /// Both pictures, their rows a copy's pitch apart: `before`, then `after`.
    stage: u64,
    /// `after` as a texture.
    source: u64,
    to: u64,
    /// All of the texture's bytes, how many there are, and where the level
    /// begins in them.
    read: u64,
    len: usize,
    at: usize,
}

impl Canvas {
    fn new(p: &mut Provider, desc: &TextureDesc, mip: u8, layer: u32) -> Self {
        let mut ids = Ids(100);
        let (width, height) = (desc.width >> mip, desc.height >> mip);
        let texel = usize::from(format_info(desc.format).unwrap().block_bytes);
        let row = width as usize * texel;
        let size = row * height as usize;
        let (before, after) = (noise(size, 0x1234_5677), noise(size, 0x0BAD_F00D));

        let pitch = row.next_multiple_of(256);
        let mut staged = vec![0u8; 2 * pitch * height as usize];
        let rows = before.chunks(row).chain(after.chunks(row));
        for (to, from) in staged.chunks_mut(pitch).zip(rows) {
            to[..row].copy_from_slice(from);
        }
        let usage = USAGE_COPY_SRC | USAGE_COPY_DST;
        let rights = RIGHT_READ | RIGHT_WRITE;
        let bytes = staged.len() as u64;
        let held = buffer(p, ids.next(), bytes, usage);
        let stage = view(p, ids.next(), held, bytes, usage, rights);
        upload_in(p, &mut ids, stage, &staged, 32 * 1024);

        let tex = texture_of(p, ids.next(), desc);
        let len = bytes_of(desc) as usize;
        let read = map_view(p, ids.next(), tex, len as u64);
        let to = TextureViewDesc {
            texture: tex,
            base_mip: mip,
            mip_count: 1,
            dimension: desc.dimension,
            aspect: ASPECT_COLOUR,
            base_layer: 0,
            layer_count: if desc.dimension == TEXTURE_DIM_2D_ARRAY {
                desc.depth_or_layers
            } else {
                1
            },
            format: desc.format,
            usage,
            rights,
        };
        let plain = tex2d(width, height, desc.format, usage);
        let source = TextureViewDesc {
            texture: texture_of(p, ids.next(), &plain),
            base_mip: 0,
            dimension: TEXTURE_DIM_2D,
            layer_count: 1,
            ..to
        };
        let to = texture_view_of(p, ids.next(), &to);
        let source = texture_view_of(p, ids.next(), &source);
        // Mip levels of all layers follow one another, the largest first.
        let above: usize = (0..mip)
            .map(|m| (desc.width >> m) as usize * (desc.height >> m) as usize * texel)
            .sum();
        let at = above * desc.depth_or_layers as usize + size * layer as usize;
        let mut canvas = Canvas {
            ids,
            width,
            height,
            layer,
            texel,
            before,
            after,
            stage,
            source,
            to,
            read,
            len,
            at,
        };
        let mut items = Vec::new();
        let whole = canvas.whole();
        canvas.put(&mut items, 1, place(source, whole, 0), whole, height, 1);
        canvas.submit(p, &items);
        canvas
    }

    fn whole(&self) -> Part {
        [0, 0, self.width, self.height]
    }

    /// Copy `part` of a staged picture, the first or the second, in images of
    /// `rows` rows. Of two layers the other is the picture that follows.
    fn put(
        &self,
        items: &mut Vec<u8>,
        picture: u64,
        to: TextureCopy,
        part: Part,
        rows: u32,
        layers: u32,
    ) {
        let [x, y, ..] = part;
        let pitch = (self.width as usize * self.texel).next_multiple_of(256) as u64;
        let from = BufferCopy {
            view: self.stage,
            offset: (picture * u64::from(self.height) + u64::from(y)) * pitch
                + u64::from(x) * self.texel as u64,
            bytes_per_row: pitch as u32,
            rows_per_image: rows,
        };
        let mut item = [0u8; COPY_ITEM_LEN_BT];
        item_copy_buffer_texture(&mut item, &from, &to, &extent(part, layers)).unwrap();
        items.extend_from_slice(&item);
    }

    /// Copy `part` of the second picture to its place.
    fn copy(&self, items: &mut Vec<u8>, from: Origin, part: Part) {
        let to = place(self.to, part, self.layer);
        match from {
            Origin::Buffer => self.put(items, 1, to, part, part[3], 1),
            Origin::Laid => self.put(items, 1, to, part, self.height, 1),
            Origin::Texture => {
                let mut item = [0u8; COPY_ITEM_LEN_TT];
                let from = place(self.source, part, 0);
                item_copy_texture_texture(&mut item, &from, &to, &extent(part, 1)).unwrap();
                items.extend_from_slice(&item);
            }
        }
    }

    fn submit(&mut self, p: &mut Provider, items: &[u8]) {
        submit(p, self.ids.next(), QUEUE_RASTER, &[], items);
        p.release_settled(self.ids.next());
    }

    /// Put the first picture there, copy `parts` of the second over it in one
    /// submission, and compare every byte the texture holds.
    fn check(&mut self, p: &mut Provider, what: &str, from: Origin, parts: &[Part]) {
        let whole = self.whole();
        let mut items = Vec::new();
        let to = place(self.to, whole, self.layer);
        self.put(&mut items, 0, to, whole, self.height, 1);
        for part in parts {
            self.copy(&mut items, from, *part);
        }
        self.submit(p, &items);
        let got = read_all(p, self.ids.next(), self.read, self.len);
        p.release_settled(self.ids.next());

        let mut want = vec![0u8; self.len];
        want[self.at..self.at + self.before.len()].copy_from_slice(&self.before);
        for part in parts {
            self.over(&mut want, self.at, &self.after, *part);
        }
        self.compare(&format!("{what}, from {from:?}"), &got, &want);
    }

    /// Put the second picture there and the first in the layer after it, copy
    /// `part` of the first and of the second over them as one copy, and
    /// compare.
    fn check_two(&mut self, p: &mut Provider, what: &str, part: Part) {
        let whole = self.whole();
        let mut items = Vec::new();
        for (picture, layer) in [(1, self.layer), (0, self.layer + 1)] {
            let to = place(self.to, whole, layer);
            self.put(&mut items, picture, to, whole, self.height, 1);
        }
        let to = place(self.to, part, self.layer);
        self.put(&mut items, 0, to, part, self.height, 2);
        self.submit(p, &items);
        let got = read_all(p, self.ids.next(), self.read, self.len);
        p.release_settled(self.ids.next());

        let mut want = vec![0u8; self.len];
        let next = self.at + self.before.len();
        for (at, picture, part) in [
            (self.at, &self.after, whole),
            (self.at, &self.before, part),
            (next, &self.before, whole),
            (next, &self.after, part),
        ] {
            self.over(&mut want, at, picture, part);
        }
        self.compare(what, &got, &want);
    }

    /// Put `part` of `picture` into the level of `held` that begins at `at`.
    fn over(&self, held: &mut [u8], at: usize, picture: &[u8], part: Part) {
        let [x, y, w, h] = part.map(|v| v as usize);
        let row = self.width as usize * self.texel;
        for y in y..y + h {
            let run = y * row + x * self.texel..y * row + (x + w) * self.texel;
            held[at..][run.clone()].copy_from_slice(&picture[run]);
        }
    }

    fn compare(&self, what: &str, got: &[u8], want: &[u8]) {
        if got == want {
            return;
        }
        // Which 64 x 64 squares are wrong, by the level's place in the texture
        // counted from the one copied into.
        let level = self.before.len() as i64;
        let mut wrong = std::collections::BTreeMap::new();
        let texels = got.chunks(self.texel).zip(want.chunks(self.texel));
        for (i, _) in texels.enumerate().filter(|(_, (got, want))| got != want) {
            let from = (i * self.texel) as i64 - self.at as i64;
            let texel = (from.rem_euclid(level) as usize / self.texel) as u32;
            let (x, y) = (texel % self.width, texel / self.width);
            *wrong
                .entry((from.div_euclid(level), x / 64 * 64, y / 64 * 64))
                .or_insert(0u32) += 1;
        }
        let squares = wrong.len();
        let some: Vec<_> = wrong.into_iter().take(12).collect();
        panic!("{what}: {squares} squares wrong, ((level, x, y), texels) {some:?}");
    }
}

fn upload_in(p: &mut Provider, ids: &mut Ids, view: u64, bytes: &[u8], piece: usize) {
    let mut rec = vec![0u8; piece + 256];
    for (i, chunk) in bytes.chunks(piece).enumerate() {
        let corr = ids.next();
        let n = req_upload(&mut rec, corr, view, (i * piece) as u64, chunk).unwrap();
        p.send(&rec[..n]);
        assert_ok(&p.drain(), corr, "upload");
        p.release_settled(ids.next());
    }
}

fn place(view: u64, [x, y, ..]: Part, z: u32) -> TextureCopy {
    TextureCopy {
        view,
        mip: 0,
        x,
        y,
        z,
        aspect: ASPECT_COLOUR,
    }
}

fn extent([.., width, height]: Part, depth_or_layers: u32) -> CopyExtent {
    CopyExtent {
        width,
        height,
        depth_or_layers,
    }
}

/// A texture that can be copied into and read back.
fn canvas_of(size: [u32; 3], mips: u8, dimension: u8, format: u32) -> TextureDesc {
    let usage = USAGE_TEXTURE_SAMPLE | USAGE_COPY_SRC | USAGE_COPY_DST | USAGE_MAP_READ;
    TextureDesc {
        dimension,
        depth_or_layers: size[2],
        mip_levels: mips,
        ..tex2d(size[0], size[1], format, usage)
    }
}

fn flat(width: u32, height: u32, format: u32) -> TextureDesc {
    canvas_of([width, height, 1], 1, TEXTURE_DIM_2D, format)
}

/// Parts made of whole squares, far enough apart that what one spoils no
/// other mends, and as many that are not.
const PARTS: [Part; 12] = [
    [0, 0, 64, 64],
    [192, 64, 64, 64],
    [384, 0, 128, 64],
    [576, 192, 64, 128],
    [768, 64, 192, 192],
    [960, 384, 64, 64],
    [64, 320, 64, 32],
    [256, 288, 64, 32],
    [1, 192, 64, 64],
    [130, 449, 60, 63],
    [448, 384, 37, 64],
    [640, 448, 64, 21],
];

#[test]
fn a_copy_of_whole_squares_leaves_the_squares_beside_it() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let array = canvas_of([1024, 1024, 2], 1, TEXTURE_DIM_2D_ARRAY, FORMAT_R8_UINT);
    let levels = canvas_of([2048, 2048, 1], 2, TEXTURE_DIM_2D, FORMAT_R8_UINT);
    for (what, desc, mip, layer) in [
        ("a byte", flat(1024, 1024, FORMAT_R8_UINT), 0, 0),
        ("four bytes", flat(1024, 1024, FORMAT_RGBA8_UINT), 0, 0),
        ("eight bytes", flat(1024, 512, FORMAT_RGBA16_UINT), 0, 0),
        ("a layer", array, 0, 1),
        ("a level", levels, 1, 0),
    ] {
        let mut canvas = Canvas::new(&mut p, &desc, mip, layer);
        for from in ALL {
            canvas.check(&mut p, what, from, &PARTS);
        }
        // From a texture the driver's groups are those of the picture up to
        // the part's end, so only parts at the far end have any.
        let end = [canvas.width - 64, canvas.height - 64, 64, 64];
        canvas.check(&mut p, what, Origin::Texture, &[end]);
    }
}

#[test]
fn a_copy_that_ends_with_the_picture_leaves_the_squares_beside_it() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    // What is left of the last squares counts as whole ones. It is one texel
    // of 1025 and of 1089, and the last part of that picture a single one.
    for (width, height) in [(1100, 1090), (1025, 1089)] {
        let mut canvas = Canvas::new(&mut p, &flat(width, height, FORMAT_R8_UINT), 0, 0);
        let (right, below) = (width / 64 * 64, height / 64 * 64);
        let parts = [
            [right, 64, width - right, 64],
            [right, 384, width - right, 192],
            [64, below, 64, height - below],
            [384, below, 192, height - below],
            [right, below, width - right, height - below],
            // Cut in two after their first squares, these are whole squares
            // again.
            [right - 64, 768, width - right + 64, 64],
            [768, below - 64, 64, height - below + 64],
        ];
        for from in ALL {
            for part in parts {
                let what = format!("{part:?} of {width} x {height}");
                canvas.check(&mut p, &what, from, &[part]);
            }
        }
    }
}

#[test]
fn bands_and_columns_of_whole_squares_leave_the_rest() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut canvas = Canvas::new(&mut p, &flat(1024, 1088, FORMAT_R8_UINT), 0, 0);
    for from in ALL {
        for part in [
            [0, 0, 1024, 64],
            [0, 64, 1024, 64],
            [0, 960, 1024, 128],
            [0, 0, 64, 1088],
            [64, 0, 64, 1088],
            [832, 0, 192, 1088],
            [0, 0, 1023, 1087],
        ] {
            canvas.check(&mut p, &format!("{part:?}"), from, &[part]);
        }
        // Squares side by side in one submission: each finds what the one
        // before it wrote.
        let squares: Vec<Part> = (0..16 * 17)
            .map(|i| [i % 16 * 64, i / 16 * 64, 64, 64])
            .filter(|[x, y, ..]| (x + y) / 64 % 3 != 0)
            .collect();
        canvas.check(&mut p, "squares side by side", from, &squares);
    }
}

#[test]
fn a_part_from_a_buffer_laid_out_like_the_picture_is_only_a_part() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    // A small picture: this has nothing to do with groups of squares.
    let mut canvas = Canvas::new(&mut p, &flat(64, 48, FORMAT_RGBA8_UINT), 0, 0);
    for part in [[0, 0, 16, 16], [0, 0, 64, 16], [0, 0, 16, 48], [0, 0, 1, 1]] {
        for from in ALL {
            canvas.check(&mut p, &format!("{part:?} of 64 x 48"), from, &[part]);
        }
    }
}

#[test]
fn a_slice_copied_into_a_new_volume_is_there_at_its_first_read() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let volume = canvas_of([128, 96, 4], 1, TEXTURE_DIM_3D, FORMAT_R8_UINT);
    let mut canvas = Canvas::new(&mut p, &volume, 0, 2);
    canvas.check(&mut p, "a whole slice", Origin::Buffer, &[]);
}

#[test]
fn a_part_of_a_slice_goes_to_that_slice() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    for (size, slice) in [([128, 96, 4], 2), ([1024, 1024, 2], 1)] {
        let volume = canvas_of(size, 1, TEXTURE_DIM_3D, FORMAT_R8_UINT);
        let mut canvas = Canvas::new(&mut p, &volume, 0, slice);
        let [w, h, _] = size;
        for part in [
            [16, 16, 50, 20],
            [0, 0, 64, 64],
            [w - 64, h - 32, 64, 32],
            [0, 32, w, 32],
        ] {
            for from in ALL {
                canvas.check(&mut p, &format!("{part:?} of {size:?}"), from, &[part]);
            }
        }
    }
}

#[test]
fn a_part_of_two_layers_or_slices_goes_to_both() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    for dimension in [TEXTURE_DIM_2D_ARRAY, TEXTURE_DIM_3D] {
        let desc = canvas_of([1024, 1024, 3], 1, dimension, FORMAT_R8_UINT);
        let mut canvas = Canvas::new(&mut p, &desc, 0, 1);
        for part in [[0, 0, 64, 64], [128, 192, 64, 64], [5, 6, 70, 80]] {
            let what = format!("{part:?} of two, dimension {dimension}");
            canvas.check_two(&mut p, &what, part);
        }
    }
}

#[test]
fn a_new_volume_is_clear_whatever_its_memory_held() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut ids = Ids(100);
    // It keeps the block of memory that it and the others are cut from: the
    // system would take an empty one back, and give it again clear.
    texture_of(&mut p, ids.next(), &flat(64, 64, FORMAT_R8_UINT));
    let volume = canvas_of([1024, 1024, 3], 1, TEXTURE_DIM_3D, FORMAT_R8_UINT);
    let len = bytes_of(&volume) as usize;
    for turn in 0..3 {
        // A picture of the volume's size, filled, and gone.
        let tex = texture_of(&mut p, ids.next(), &flat(1024, 3 * 1024, FORMAT_R8_UINT));
        let all = whole_view(&mut p, &mut ids, tex, len);
        let picture = noise(len, 0x0BAD_F00D);
        upload_in(&mut p, &mut ids, all, &picture, 32 * 1024);
        assert!(read_all(&mut p, ids.next(), all, len) == picture);
        give_up(&mut p, &mut ids, all, tex);

        let tex = texture_of(&mut p, ids.next(), &volume);
        let all = whole_view(&mut p, &mut ids, tex, len);
        let got = read_all(&mut p, ids.next(), all, len);
        let left = got.iter().filter(|b| **b != 0).count();
        assert_eq!(left, 0, "bytes of what was there before, volume {turn}");
        give_up(&mut p, &mut ids, all, tex);
    }
}

fn give_up(p: &mut Provider, ids: &mut Ids, view: u64, tex: u64) {
    release(p, ids.next(), OP_RELEASE_VIEW, view);
    release(p, ids.next(), OP_DESTROY_RESOURCE, tex);
    p.release_settled(ids.next());
}

/// A view a texture is uploaded and read back by, whole.
fn whole_view(p: &mut Provider, ids: &mut Ids, tex: u64, len: usize) -> u64 {
    let usage = USAGE_COPY_SRC | USAGE_COPY_DST | USAGE_MAP_READ;
    let rights = RIGHT_READ | RIGHT_WRITE | RIGHT_MAP;
    view(p, ids.next(), tex, len as u64, usage, rights)
}

#[test]
fn a_picture_uploaded_in_bands_of_whole_squares_is_whole() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut ids = Ids(100);
    // 64 rows of 960 bytes are about the most one request carries.
    let volume = canvas_of([960, 128, 3], 1, TEXTURE_DIM_3D, FORMAT_R8_UINT);
    for desc in [flat(960, 1216, FORMAT_R8_UINT), volume] {
        let tex = texture_of(&mut p, ids.next(), &desc);
        let len = bytes_of(&desc) as usize;
        let all = whole_view(&mut p, &mut ids, tex, len);
        let picture = noise(len, 0x0BAD_F00D);
        const BAND: usize = 64 * 960;
        upload_in(&mut p, &mut ids, all, &picture, BAND);
        let got = read_all(&mut p, ids.next(), all, len);
        p.release_settled(ids.next());
        let bands = got.chunks(BAND).zip(picture.chunks(BAND));
        let lost: Vec<usize> = bands
            .enumerate()
            .filter(|(_, (got, want))| got != want)
            .map(|(i, _)| i)
            .collect();
        let shape = [desc.width, desc.height, desc.depth_or_layers];
        assert!(
            lost.is_empty(),
            "bands of {shape:?} that are wrong: {lost:?}"
        );
    }
}

#[test]
fn a_whole_frame_goes_from_texture_to_texture() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    for (width, height) in [(1920, 1080), (1024, 1024)] {
        let mut canvas = Canvas::new(&mut p, &flat(width, height, FORMAT_RGBA8_UNORM), 0, 0);
        let whole = canvas.whole();
        for from in ALL {
            canvas.check(&mut p, "a whole frame", from, &[whole]);
        }
    }
}
