//! The reference rasteriser of the `VideoDraw` contract
//! (`fluxor_abi::contracts::video_draw`): the code whose output defines what
//! a draw list looks like. Any other rasteriser conforms by producing the
//! same bytes for the conformance vectors.
//!
//! A consumer links what it needs:
//!
//! - `Ingest` reads the stream: it admits every record through the
//!   contract's `Sequence`, files resource bytes in a `Store` (computing
//!   the SHA-256 that makes a resource usable) and retains the last
//!   committed frame's records.
//! - `replay` draws a retained frame into a `Band`, a few rows at a time,
//!   through a `Painter` that holds the paint state, visiting only the
//!   records the frame's `Index` says reach those rows. A band is 8-bit red,
//!   green and blue; `Band::row_rgb565` and `Band::row_rgba8` convert a
//!   finished row to an output format.
//! - `Target` is what a `Painter` draws on: a record resolves to items, once
//!   for every machine, and each item's pixels are the target's to write. A
//!   `Band` is the one a processor walks row by row.
//! - `Scene` is the `Target` that writes a frame down for a GPU: a record for
//!   each item and, for each square of 16 × 16 pixels, the list of those that
//!   reach it (`layout`). A shader draws a square by reading its list and
//!   giving each pixel what `rules` gives it. `Textures` keeps the pictures
//!   and marks it draws with, and says what to copy into them.
//! - `rules` is what a pixel becomes: coverage, a border's owner, a scaled
//!   picture's texels, and every blend. No target holds a second copy of
//!   them: a GPU is given the translation `fluxor_tools::shader_rules` makes
//!   of the file.
//! - `Input` holds one raster input a SURFACE record places: the regions
//!   of a `VideoRaster` stream read into the consumer's two buffers.
//! - `layers` answers where a display puts the raster inputs it shows
//!   itself, on layers under the picture (`Surfaces::placed`): the band is
//!   then premultiplied (`Band::group`), and a SURFACE clears its box.
//! - `Direct` names the bands of a picture that are one RGB565 raster input
//!   at a whole-number scale, and writes them from its texels undrawn.
//! - `BandCache` keeps finished RGB565 bands of a picture shown for many
//!   refreshes, encoded as runs and literals, and writes them back byte for
//!   byte.
//! - `coverage::corner` and `coverage::join` are the contract's reference
//!   functions for rounded corners and border joins, `coverage::atan2` and
//!   `isqrt` the ones gradients measure with; `path` is its reference code
//!   for flattening, stroking and a path's coverage; `shade` for the
//!   paints: the chain inverse, each gradient's `t`, the stops and
//!   patterns.
//!
//! Compositing is source-over onto an opaque destination, or onto a
//! premultiplied one for a group and for a picture shown over layers, in
//! 8-bit sRGB-encoded colour with exact integer rounding (`round`). The same
//! stream gives the same bytes on every target: all arithmetic is integer,
//! of explicit width, and no input can make it overflow or panic.
//! Nothing here allocates; every table is the caller's.

#![deny(clippy::float_arithmetic)]

pub mod atlas;
pub mod band;
pub mod band_cache;
pub mod coverage;
pub mod filter;
pub mod ingest;
pub mod input;
pub mod layout;
pub mod paint;
pub mod path;
pub mod replay;
pub mod resources;
pub mod round;
mod rows;
pub mod rules;
pub mod scene;
pub mod shade;
pub mod source;
pub mod target;
pub mod whole;

/// Move `len` bytes of `buf` from `from` down to `to` (`to <= from`).
/// Nothing moves when either range leaves the buffer.
fn shift_down(buf: &mut [u8], from: usize, len: usize, to: usize) {
    let fits = from.checked_add(len).is_some_and(|end| end <= buf.len());
    if !fits || to > from || to == from || len == 0 {
        return;
    }
    // SAFETY: both ranges lie inside `buf` (`to <= from` and `from + len`
    // is within it); `copy` allows them to overlap.
    unsafe {
        let base = buf.as_mut_ptr();
        core::ptr::copy(base.add(from), base.add(to), len);
    }
}

/// Copy `len` bytes of `buf` from `from` up to `to`, the two ranges apart:
/// whether they were, inside the buffer.
fn copy_down(buf: &mut [u8], from: usize, len: usize, to: usize) -> bool {
    let apart = from.checked_add(len).is_some_and(|end| end <= to);
    if !apart || to.checked_add(len).is_none_or(|end| end > buf.len()) {
        return false;
    }
    // SAFETY: `from + len <= to` and `to + len` is within `buf`, so both
    // ranges lie inside it and do not overlap.
    unsafe {
        let base = buf.as_mut_ptr();
        core::ptr::copy_nonoverlapping(base.add(from), base.add(to), len);
    }
    true
}

pub use atlas::Textures;
pub use band::{Band, BAND_BPP, GROUP_BPP};
pub use band_cache::BandCache;
pub use coverage::Shape;
pub use ingest::{fault_text, Event, Ingest};
pub use input::Input;
pub use paint::{Painter, Saved, Short};
pub use replay::{intersect, layers, replay, surface_reach, Entry, Index, Layers};
pub use resources::{Held, Slot, Store};
pub use scene::{Atlas, Scene};
pub use shade::{Inverse, Param, Sample, Shader};
pub use source::{
    GlyphPictures, NoSurfaces, Origin, Resources, Strike, Surfaces, TexelFormat, Texels,
};
pub use target::Target;
pub use whole::{Direct, Picture, Plain, Rows};
