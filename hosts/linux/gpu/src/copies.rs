//! Copies into textures, each in a form in which every driver changes the
//! texels it names and no others.
//!
//! A copy of a whole mip level goes to the driver as it comes. Of the copies
//! of a part, Mesa's V3D driver carries out three kinds wrongly:
//!
//! 1. It draws a copy in squares of 64 × 64, 64 × 32 or 32 × 32 texels, by
//!    the format, and in groups of squares where what it draws in has 256 or
//!    more. A copy made of whole squares it takes for one that leaves nothing
//!    of what was there, and the rest of every group it touches is lost.
//! 2. A copy to the level's origin, from a buffer whose rows and images are as
//!    long as the level's, it takes for a copy of the whole level.
//! 3. A copy from a buffer into part of a volume's slice goes to the first
//!    slice.
//!
//! And wgpu, with any driver, takes a volume for new until its first slice is
//! written, and clears it before its first read. [`clear_volume`] writes every
//! slice.
//!
//! Nothing here asks which driver it is. The forms mean the same to all, and
//! cost one small copy more where a copy is made of whole squares: so there
//! is one path, and a test on any adapter runs it.

use wgpu::{
    CommandEncoder, Extent3d, Origin3d, PollError, TexelCopyBufferInfo, TexelCopyBufferLayout,
    TexelCopyTextureInfo, Texture, TextureDimension,
};

/// What V3D's squares are made of, whatever the format.
const SQUARE: u32 = 32;
/// The fewest squares V3D draws in groups.
const GROUPED: u32 = 256;

/// The device, and the queue for what has to be done ahead of a copy.
#[derive(Clone, Copy)]
pub struct Gpu<'a> {
    pub device: &'a wgpu::Device,
    pub queue: &'a wgpu::Queue,
}

impl Gpu<'_> {
    fn encoder(&self) -> CommandEncoder {
        self.device.create_command_encoder(&Default::default())
    }

    /// Submit `enc` and wait for its end: not every driver has a texture
    /// written before the same submission reads it.
    fn run(&self, enc: CommandEncoder) -> Result<(), PollError> {
        self.queue.submit([enc.finish()]);
        self.device.poll(wgpu::PollType::Wait).map(|_| ())
    }

    /// A texture that holds `size` texels on their way to `dst`.
    fn between(&self, dst: &TexelCopyTextureInfo<'_>, size: Extent3d) -> Texture {
        self.device.create_texture(&wgpu::TextureDescriptor {
            label: None,
            size,
            mip_level_count: 1,
            sample_count: 1,
            dimension: dst.texture.dimension(),
            format: dst.texture.format(),
            usage: wgpu::TextureUsages::COPY_SRC | wgpu::TextureUsages::COPY_DST,
            view_formats: &[],
        })
    }
}

/// Columns and rows, of texels.
type Texels = [u32; 2];

/// A rectangle of a mip level, to be copied into.
struct Area {
    level: Texels,
    at: Texels,
    size: Texels,
}

/// A part of a copy: how far into it the part begins, and its size.
struct Piece {
    skip: Texels,
    size: Texels,
}

impl Area {
    fn of(dst: &TexelCopyTextureInfo<'_>, size: Extent3d) -> Self {
        let level = |n: u32| (n >> dst.mip_level).max(1);
        Self {
            level: [level(dst.texture.width()), level(dst.texture.height())],
            at: [dst.origin.x, dst.origin.y],
            size: [size.width, size.height],
        }
    }

    fn is_level(&self) -> bool {
        self.size == self.level
    }

    /// The level up to the area's end.
    fn end(&self) -> Texels {
        [0, 1].map(|i| self.at[i] + self.size[i])
    }

    /// Whether it is made of whole squares, and not all there is, of what the
    /// driver draws in: a picture of `drawn` texels, large enough for groups.
    /// What the level's end leaves of a square counts as a whole one.
    fn in_squares(&self, drawn: Texels) -> bool {
        let squares = drawn[0].div_ceil(SQUARE) * drawn[1].div_ceil(SQUARE);
        let whole = |i: usize| {
            self.at[i].is_multiple_of(SQUARE)
                && (self.size[i].is_multiple_of(SQUARE) || self.end()[i] == self.level[i])
        };
        self.size != drawn && squares >= GROUPED && whole(0) && whole(1)
    }

    /// Whether it is made of whole squares, and of one texel: the level's
    /// last, alone in its square.
    fn is_lone(&self, drawn: Texels) -> bool {
        self.size == [1, 1] && self.in_squares(drawn)
    }

    /// What to copy it in: in one piece, or, if it is made of whole squares,
    /// its first column or row and then the rest, neither of which is.
    fn pieces(&self, drawn: Texels) -> Vec<Piece> {
        let [w, h] = self.size;
        let piece = |skip, size| Piece { skip, size };
        if !self.in_squares(drawn) || self.is_lone(drawn) {
            vec![piece([0, 0], [w, h])]
        } else if w > h {
            vec![piece([0, 0], [1, h]), piece([1, 0], [w - 1, h])]
        } else {
            vec![piece([0, 0], [w, 1]), piece([0, 1], [w, h - 1])]
        }
    }
}

impl Piece {
    fn within<'t>(&self, at: TexelCopyTextureInfo<'t>) -> TexelCopyTextureInfo<'t> {
        let origin = Origin3d {
            x: at.origin.x + self.skip[0],
            y: at.origin.y + self.skip[1],
            z: at.origin.z,
        };
        TexelCopyTextureInfo { origin, ..at }
    }

    /// The layout of its texels in a buffer that holds one layer of the copy
    /// as `layout` says. Its images are taller than the level, which is of no
    /// account in one layer: no driver takes them for the level's.
    fn layout(
        &self,
        area: &Area,
        dst: &TexelCopyTextureInfo<'_>,
        layout: TexelCopyBufferLayout,
    ) -> TexelCopyBufferLayout {
        let texel = dst.texture.format().block_copy_size(Some(dst.aspect));
        let across = u64::from(self.skip[0]) * u64::from(texel.unwrap_or(0));
        let down = u64::from(self.skip[1]) * u64::from(layout.bytes_per_row.unwrap_or(0));
        TexelCopyBufferLayout {
            offset: layout.offset + down + across,
            bytes_per_row: layout.bytes_per_row,
            rows_per_image: Some(area.level[1] + 1),
        }
    }

    fn extent(&self, layers: u32) -> Extent3d {
        Extent3d {
            width: self.size[0],
            height: self.size[1],
            depth_or_array_layers: layers,
        }
    }
}

fn is_empty(size: Extent3d) -> bool {
    size.width == 0 || size.height == 0 || size.depth_or_array_layers == 0
}

/// Record a copy from a texture. `enc` holds nothing yet: what the copy needs
/// done ahead of it is submitted here.
pub fn from_texture(
    gpu: Gpu<'_>,
    enc: &mut CommandEncoder,
    src: TexelCopyTextureInfo<'_>,
    dst: TexelCopyTextureInfo<'_>,
    size: Extent3d,
) -> Result<(), PollError> {
    if is_empty(size) {
        return Ok(());
    }
    let layers = size.depth_or_array_layers;
    let area = Area::of(&dst, size);
    // V3D draws in the level up to the copy's end.
    let drawn = area.end();
    if !area.is_lone(drawn) {
        for piece in area.pieces(drawn) {
            enc.copy_texture_to_texture(piece.within(src), piece.within(dst), piece.extent(layers));
        }
        return Ok(());
    }
    // The texel goes with the one before it: two are not a whole square.
    let (on, two) = if area.at[0] != 0 {
        ([1, 0], [2, 1])
    } else {
        ([0, 1], [1, 2])
    };
    let origin = Origin3d {
        x: dst.origin.x - on[0],
        y: dst.origin.y - on[1],
        z: dst.origin.z,
    };
    let dst = TexelCopyTextureInfo { origin, ..dst };
    let one = Piece {
        skip: on,
        size: [1, 1],
    };
    let two = Piece {
        skip: [0, 0],
        size: two,
    }
    .extent(layers);
    let held = gpu.between(&dst, two);
    let mut first = gpu.encoder();
    first.copy_texture_to_texture(dst, held.as_image_copy(), two);
    first.copy_texture_to_texture(src, one.within(held.as_image_copy()), size);
    gpu.run(first)?;
    enc.copy_texture_to_texture(held.as_image_copy(), dst, two);
    Ok(())
}

/// Whether bytes go into a texture by way of another, in a submission ahead
/// of the copy's own: those of a part of any slice but a volume's first, and
/// of the texel no cut helps.
pub fn by_texture(dst: &TexelCopyTextureInfo<'_>, size: Extent3d) -> bool {
    let area = Area::of(dst, size);
    let slices = dst.texture.dimension() == TextureDimension::D3
        && dst.origin.z + size.depth_or_array_layers > 1;
    !is_empty(size) && !area.is_level() && (slices || area.is_lone(area.level))
}

/// Record a copy from a buffer. If it goes [`by_texture`], `enc` holds nothing
/// yet.
pub fn from_buffer(
    gpu: Gpu<'_>,
    enc: &mut CommandEncoder,
    src: TexelCopyBufferInfo<'_>,
    dst: TexelCopyTextureInfo<'_>,
    size: Extent3d,
) -> Result<(), PollError> {
    if is_empty(size) {
        return Ok(());
    }
    if by_texture(&dst, size) {
        let held = gpu.between(&dst, size);
        let mut first = gpu.encoder();
        first.copy_buffer_to_texture(src, held.as_image_copy(), size);
        gpu.run(first)?;
        return from_texture(gpu, enc, held.as_image_copy(), dst, size);
    }
    let area = Area::of(&dst, size);
    if area.is_level() {
        enc.copy_buffer_to_texture(src, dst, size);
        return Ok(());
    }
    // More than one layer comes with both the rows' pitch and the images'.
    let rows = src.layout.rows_per_image.unwrap_or(0);
    let image = u64::from(rows) * u64::from(src.layout.bytes_per_row.unwrap_or(0));
    for layer in 0..size.depth_or_array_layers {
        let given = TexelCopyBufferLayout {
            offset: src.layout.offset + u64::from(layer) * image,
            ..src.layout
        };
        let origin = Origin3d {
            z: dst.origin.z + layer,
            ..dst.origin
        };
        let dst = TexelCopyTextureInfo { origin, ..dst };
        for piece in area.pieces(area.level) {
            let layout = piece.layout(&area, &dst, given);
            let src = TexelCopyBufferInfo { layout, ..src };
            enc.copy_buffer_to_texture(src, piece.within(dst), piece.extent(1));
        }
    }
    Ok(())
}

/// Queue `bytes`, rows of `row` bytes each, to be written into one layer: they
/// are there once what is queued has been submitted and has ended.
pub fn write(
    gpu: Gpu<'_>,
    dst: TexelCopyTextureInfo<'_>,
    bytes: &[u8],
    row: u32,
    size: Extent3d,
) -> Result<(), PollError> {
    let given = TexelCopyBufferLayout {
        offset: 0,
        bytes_per_row: Some(row),
        rows_per_image: None,
    };
    if by_texture(&dst, size) {
        let held = gpu.between(&dst, size);
        gpu.queue
            .write_texture(held.as_image_copy(), bytes, given, size);
        gpu.run(gpu.encoder())?;
        let mut enc = gpu.encoder();
        from_texture(gpu, &mut enc, held.as_image_copy(), dst, size)?;
        gpu.queue.submit([enc.finish()]);
        return Ok(());
    }
    let area = Area::of(&dst, size);
    if area.is_level() {
        gpu.queue.write_texture(dst, bytes, given, size);
        return Ok(());
    }
    for piece in area.pieces(area.level) {
        let layout = piece.layout(&area, &dst, given);
        gpu.queue
            .write_texture(piece.within(dst), bytes, layout, piece.extent(1));
    }
    Ok(())
}

/// Zero a new volume, slice by slice. wgpu clears a large one by parts of its
/// slices, all of which V3D puts in the first, and the others keep what their
/// memory held.
pub fn clear_volume(gpu: Gpu<'_>, volume: &Texture) -> Result<(), PollError> {
    let texel = volume.format().block_copy_size(None).unwrap_or(0);
    let pitch = |width: u32| (width * texel).next_multiple_of(wgpu::COPY_BYTES_PER_ROW_ALIGNMENT);
    // Zeroed as it is mapped, and in place before anything reads it.
    let zeros = gpu.device.create_buffer(&wgpu::BufferDescriptor {
        label: None,
        size: u64::from(pitch(volume.width())) * u64::from(volume.height()),
        usage: wgpu::BufferUsages::COPY_SRC,
        mapped_at_creation: true,
    });
    zeros.unmap();
    gpu.run(gpu.encoder())?;
    let mut enc = gpu.encoder();
    for mip_level in 0..volume.mip_level_count() {
        let level = |n: u32| (n >> mip_level).max(1);
        let slice = Extent3d {
            width: level(volume.width()),
            height: level(volume.height()),
            depth_or_array_layers: 1,
        };
        for z in 0..level(volume.depth_or_array_layers()) {
            enc.copy_buffer_to_texture(
                TexelCopyBufferInfo {
                    buffer: &zeros,
                    layout: TexelCopyBufferLayout {
                        offset: 0,
                        bytes_per_row: Some(pitch(slice.width)),
                        rows_per_image: Some(slice.height),
                    },
                },
                TexelCopyTextureInfo {
                    mip_level,
                    origin: Origin3d { x: 0, y: 0, z },
                    ..volume.as_image_copy()
                },
                slice,
            );
        }
    }
    gpu.run(enc)?;
    zeros.destroy();
    Ok(())
}
